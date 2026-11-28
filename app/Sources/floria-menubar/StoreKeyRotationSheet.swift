import AppKit
import SwiftUI

/// Replace the store key. The daemon publishes the new key's recovery file before changing
/// anything, so the sheet collects the same passphrase pair as a recovery-key export.
struct StoreKeyRotationSheet: View {
    let rotate: @MainActor (String, String) async throws -> StoreKeyRotationReport
    let completed: @MainActor (StoreKeyRotationReport) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var passphrase = ""
    @State private var confirmation = ""
    @State private var errorMessage: String?
    @State private var isRotating = false

    private var validationMessage: String? {
        if !passphrase.isEmpty && passphrase.count < 12 {
            return "Use at least 12 characters."
        }
        if !confirmation.isEmpty && passphrase != confirmation {
            return "Passphrases do not match."
        }
        return nil
    }

    private var canRotate: Bool {
        passphrase.count >= 12
            && passphrase == confirmation
            && !isRotating
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: "arrow.triangle.2.circlepath")
                    .font(.system(size: 24, weight: .medium))
                    .foregroundStyle(.orange)
                    .frame(width: 48, height: 48)
                    .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 11))

                VStack(alignment: .leading, spacing: 5) {
                    Text("Rotate Store Key")
                        .font(.title2.weight(.semibold))
                    Text(
                        "Floria generates a new store key inside the Secure Enclave and saves its recovery key first. Secrets stay as they are."
                    )
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Label(
                    "Backups made before now still need the previous recovery key. Keep it until those backups are no longer needed.",
                    systemImage: "externaldrive")
                Label(
                    "Any other copy of the previous key, such as a Keychain item, can still open those old backups.",
                    systemImage: "key")
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)

            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 12) {
                GridRow {
                    Text("New passphrase")
                        .foregroundStyle(.secondary)
                    SecureField("At least 12 characters", text: $passphrase)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 280)
                }
                GridRow {
                    Text("Confirm")
                        .foregroundStyle(.secondary)
                    SecureField("Enter it again", text: $confirmation)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 280)
                }
            }

            if let message = errorMessage ?? validationMessage {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.orange)
            }

            Divider()

            HStack {
                Button("Cancel", role: .cancel) {
                    clearPassphrases()
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)
                .disabled(isRotating)

                Spacer()

                Button {
                    chooseDestinationAndRotate()
                } label: {
                    if isRotating {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Text("Save Recovery Key and Rotate…")
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!canRotate)
            }
        }
        .padding(24)
        .frame(width: 560)
    }

    private func chooseDestinationAndRotate() {
        guard canRotate else { return }
        let panel = NSSavePanel()
        panel.title = "Save the New Floria Recovery Key"
        panel.prompt = "Rotate"
        panel.canCreateDirectories = true
        panel.nameFieldStringValue = "Floria Recovery Key.age"
        guard panel.runModal() == .OK, let url = panel.url else { return }

        errorMessage = nil
        isRotating = true
        Task {
            do {
                let report = try await rotate(url.path, passphrase)
                clearPassphrases()
                completed(report)
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
                isRotating = false
            }
        }
    }

    private func clearPassphrases() {
        passphrase = ""
        confirmation = ""
    }
}
