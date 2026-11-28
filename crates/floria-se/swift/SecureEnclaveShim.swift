// C ABI over CryptoKit's Secure Enclave key agreement. CryptoKit is Swift-only, so this is the
// smallest surface Rust needs: create a key, and run one ECDH inside the enclave. Key derivation,
// AEAD and file formats stay in Rust.
//
// Status codes must match `Status` in src/ffi.rs.

import CryptoKit
import Foundation
import LocalAuthentication

private let statusOK: Int32 = 0
private let statusUnavailable: Int32 = 1
private let statusCancelled: Int32 = 2
private let statusBiometryUnavailable: Int32 = 3
private let statusInvalidKey: Int32 = 4
private let statusFailed: Int32 = 5
private let statusBufferTooSmall: Int32 = 6

private let publicKeyLength = 65
private let sharedSecretLength = 32

private func writeError(_ message: String, _ buffer: UnsafeMutablePointer<UInt8>?, _ capacity: Int) {
    guard let buffer, capacity > 0 else { return }
    let bytes = Array(message.utf8.prefix(capacity - 1))
    bytes.withUnsafeBufferPointer { buffer.update(from: $0.baseAddress!, count: bytes.count) }
    buffer[bytes.count] = 0
}

/// Map an enclave/LocalAuthentication failure to a status the caller can act on.
private func classify(_ error: Error) -> Int32 {
    let ns = error as NSError
    if ns.domain == LAErrorDomain {
        switch ns.code {
        case LAError.userCancel.rawValue, LAError.appCancel.rawValue, LAError.systemCancel.rawValue,
             LAError.userFallback.rawValue, LAError.notInteractive.rawValue:
            return statusCancelled
        case LAError.biometryNotAvailable.rawValue, LAError.biometryNotEnrolled.rawValue,
             LAError.biometryLockout.rawValue, LAError.passcodeNotSet.rawValue:
            return statusBiometryUnavailable
        default:
            return statusFailed
        }
    }
    return statusFailed
}

private func describe(_ error: Error) -> String {
    let ns = error as NSError
    return "\(ns.domain) \(ns.code): \(ns.localizedDescription)"
}

@_cdecl("floria_se_available")
public func floriaSeAvailable() -> Bool {
    SecureEnclave.isAvailable
}

/// Create a non-exportable P-256 key-agreement key. `require_biometry` adds `.biometryCurrentSet`,
/// so every use needs Touch ID and re-enrolling fingers invalidates the key.
@_cdecl("floria_se_create")
public func floriaSeCreate(
    _ requireBiometry: Bool,
    _ handleOut: UnsafeMutablePointer<UInt8>, _ handleCapacity: Int, _ handleLength: UnsafeMutablePointer<Int>,
    _ publicKeyOut: UnsafeMutablePointer<UInt8>,
    _ errorOut: UnsafeMutablePointer<UInt8>?, _ errorCapacity: Int
) -> Int32 {
    guard SecureEnclave.isAvailable else {
        writeError("Secure Enclave is not available", errorOut, errorCapacity)
        return statusUnavailable
    }
    let flags: SecAccessControlCreateFlags = requireBiometry ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage]
    var cfError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &cfError) else {
        writeError("create access control: \(String(describing: cfError?.takeRetainedValue()))", errorOut, errorCapacity)
        return statusFailed
    }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let handle = key.dataRepresentation
        let publicKey = key.publicKey.x963Representation
        guard handle.count <= handleCapacity, publicKey.count == publicKeyLength else {
            writeError("handle is \(handle.count) bytes, buffer holds \(handleCapacity)", errorOut, errorCapacity)
            return statusBufferTooSmall
        }
        handle.copyBytes(to: handleOut, count: handle.count)
        handleLength.pointee = handle.count
        publicKey.copyBytes(to: publicKeyOut, count: publicKeyLength)
        return statusOK
    } catch {
        writeError("create Secure Enclave key: \(describe(error))", errorOut, errorCapacity)
        return classify(error)
    }
}

/// Run ECDH between the enclave key behind `handle` and an uncompressed (X9.63) peer public key.
/// `reason` becomes the Touch ID prompt text ("<process> is trying to <reason>.").
@_cdecl("floria_se_ecdh")
public func floriaSeEcdh(
    _ handle: UnsafePointer<UInt8>, _ handleLength: Int,
    _ peerPublicKey: UnsafePointer<UInt8>,
    _ reason: UnsafePointer<CChar>,
    _ reuseSeconds: Double,
    _ sharedOut: UnsafeMutablePointer<UInt8>,
    _ errorOut: UnsafeMutablePointer<UInt8>?, _ errorCapacity: Int
) -> Int32 {
    guard SecureEnclave.isAvailable else {
        writeError("Secure Enclave is not available", errorOut, errorCapacity)
        return statusUnavailable
    }
    let context = LAContext()
    context.localizedReason = String(cString: reason)
    context.touchIDAuthenticationAllowableReuseDuration = reuseSeconds

    let key: SecureEnclave.P256.KeyAgreement.PrivateKey
    do {
        key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: Data(bytes: handle, count: handleLength), authenticationContext: context)
    } catch {
        writeError("load Secure Enclave key: \(describe(error))", errorOut, errorCapacity)
        return statusInvalidKey
    }
    let peer: P256.KeyAgreement.PublicKey
    do {
        peer = try P256.KeyAgreement.PublicKey(x963Representation: Data(bytes: peerPublicKey, count: publicKeyLength))
    } catch {
        writeError("parse peer public key: \(describe(error))", errorOut, errorCapacity)
        return statusFailed
    }
    do {
        let shared = try key.sharedSecretFromKeyAgreement(with: peer)
        shared.withUnsafeBytes { raw in
            precondition(raw.count == sharedSecretLength)
            sharedOut.update(from: raw.bindMemory(to: UInt8.self).baseAddress!, count: sharedSecretLength)
        }
        return statusOK
    } catch {
        writeError("Secure Enclave key agreement: \(describe(error))", errorOut, errorCapacity)
        return classify(error)
    }
}
