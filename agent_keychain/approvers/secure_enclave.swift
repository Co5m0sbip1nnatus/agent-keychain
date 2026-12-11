// Agent Keychain — Secure Enclave approver signer (macOS, CryptoKit).
//
//   akc-approver keygen BLOB [POLICY]   create a P-256 signing key inside the Secure
//                                       Enclave, write its data representation to
//                                       BLOB, print the X9.63 public key as hex.
//                                       POLICY: "presence" (default) = Touch ID, or
//                                       the Mac's login password when the sensor is
//                                       not available (lid closed, no Touch ID);
//                                       "biometry" = the enrolled fingerprints only
//   akc-approver supports POLICY        exit 0 if this build knows POLICY
//   akc-approver pubkey BLOB            print the public key (hex) of an existing blob
//   akc-approver sign BLOB STATEMENT    parse the agent-keychain statement in the
//                                       file, show ITS summary in the biometric
//                                       prompt, sign exactly its bytes after Touch
//                                       ID / Face ID (fresh LAContext, no reuse),
//                                       print the DER ECDSA (SHA-256) signature as hex
//
// The prompt text is derived from the statement that is signed, never from a
// separate argument: a caller cannot show the human one operation and have
// them authenticate another. The key is created with access control
// [.privateKeyUsage, .userPresence] (or .biometryCurrentSet): no signature
// without a fingerprint or the login password typed into the system's own
// dialog, so a signature is the human's approval. The data representation is
// an enclave-wrapped blob, usable only inside this device's Secure Enclave.

import Foundation
import CryptoKit
import LocalAuthentication

func fail(_ msg: String) -> Never {
    FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
    exit(1)
}

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

let policies: [String: SecAccessControlCreateFlags] = [
    "presence": [.privateKeyUsage, .userPresence],
    "biometry": [.privateKeyUsage, .biometryCurrentSet],
]

func accessControl(policy: String) -> SecAccessControl {
    guard let flags = policies[policy] else { fail("unknown policy \(policy)") }
    var error: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(kCFAllocatorDefault,
                                                   kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                   flags,
                                                   &error) else {
        fail("access control: \(error!.takeRetainedValue())")
    }
    return ac
}

func keygen(blob: String, policy: String) {
    guard SecureEnclave.isAvailable else { fail("no Secure Enclave on this machine") }
    do {
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl(policy: policy))
        try key.dataRepresentation.write(to: URL(fileURLWithPath: blob), options: [.atomic])
        print(hex(key.publicKey.x963Representation))
    } catch {
        fail("keygen: \(error)")
    }
}

func loadKey(blob: String, context: LAContext?) -> SecureEnclave.P256.Signing.PrivateKey {
    guard let data = FileManager.default.contents(atPath: blob) else { fail("cannot read blob") }
    do {
        if let ctx = context {
            return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data, authenticationContext: ctx)
        }
        return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
    } catch {
        fail("load key: \(error)")
    }
}

func pubkey(blob: String) {
    print(hex(loadKey(blob: blob, context: nil).publicKey.x963Representation))
}

/// Parse the strict agent-keychain statement (see helper/approval.py) and
/// build the prompt from its own fields. Anything malformed is refused.
func promptText(statement: Data) -> String {
    guard let text = String(data: statement, encoding: .utf8) else { fail("statement is not UTF-8") }
    var lines = text.components(separatedBy: "\n")
    guard lines.first == "agent-keychain-approval/v1", lines.last == "" else { fail("unsupported statement") }
    lines.removeFirst(); lines.removeLast()
    var fields: [String: String] = [:]
    for line in lines {
        guard let eq = line.firstIndex(of: "=") else { fail("malformed statement line") }
        fields[String(line[..<eq])] = String(line[line.index(after: eq)...])
    }
    guard let kind = fields["kind"], let credential = fields["credential"], let encoded = fields["summary"],
          let summary = encoded.removingPercentEncoding, let expires = fields["expires"] else {
        fail("statement is missing fields")
    }
    let shown = summary.unicodeScalars.map { $0.value >= 0x20 && $0.value < 0x7f ? String($0) : "?" }.joined()
    // Refuse rather than truncate: a human must see the whole operation they sign.
    guard shown.count <= 400 else { fail("statement summary too long to display in full; refusing to sign") }
    return "Agent Keychain \(kind) for '\(credential)': \(shown) (expires \(expires))"
}

func sign(blob: String, statementPath: String) {
    guard let statement = FileManager.default.contents(atPath: statementPath) else { fail("cannot read statement") }
    let ctx = LAContext()
    ctx.touchIDAuthenticationAllowableReuseDuration = 0      // never reuse a previous unlock
    ctx.localizedReason = promptText(statement: statement)
    let key = loadKey(blob: blob, context: ctx)
    do {
        let sig = try key.signature(for: statement)
        ctx.invalidate()
        print(hex(sig.derRepresentation))
    } catch {
        ctx.invalidate()
        fail("sign: \(error)")
    }
}

let args = CommandLine.arguments
guard args.count >= 3 else {
    fail("usage: akc-approver keygen BLOB [presence|biometry] | supports POLICY | pubkey BLOB | sign BLOB STATEMENT")
}
switch args[1] {
case "keygen": keygen(blob: args[2], policy: args.count >= 4 ? args[3] : "presence")
case "supports": exit(policies[args[2]] != nil ? 0 : 1)
case "pubkey": pubkey(blob: args[2])
case "sign":
    guard args.count >= 4 else { fail("sign needs BLOB and STATEMENT") }
    sign(blob: args[2], statementPath: args[3])
default: fail("unknown command \(args[1])")
}
