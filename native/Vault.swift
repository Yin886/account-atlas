import Foundation

/// Fork feature: encrypted password memo, one per account.
///
/// The memo plaintext is encrypted with the user's vault password reusing the exact
/// backup envelope from BackupCrypto.swift (PBKDF2-SHA256, 210k iterations, AES-256-GCM,
/// random salt + nonce per memo). Only the envelope text is stored in `Account.secretEnc`,
/// so the data file, JSON exports and encrypted/plain sync only ever carry ciphertext.
/// The vault password itself is never stored anywhere: `Store.vaultPass` lives in memory
/// only and is cleared whenever the app goes to the background (`Store.remask()`).
enum SecretMemo {
  /// Encrypt memo plaintext; returns the envelope text to store, or nil on failure.
  static func encrypt(_ plain: String, pass: String) -> String? {
    guard !pass.isEmpty, let d = try? BackupCrypto.encrypt(Data(plain.utf8), pass: pass) else { return nil }
    return String(data: d, encoding: .utf8)
  }

  /// Decrypt a stored envelope; nil when the password is wrong or the envelope is broken.
  static func decrypt(_ enc: String, pass: String) -> String? {
    guard let plain = try? BackupCrypto.decrypt(Data(enc.utf8), pass: pass) else { return nil }
    return String(data: plain, encoding: .utf8)
  }
}

extension Store {
  /// Try to unlock the vault with `pass`: verified against the first stored memo when one
  /// exists (a wrong password simply fails AES-GCM). With no memos yet, the password is
  /// accepted as the one future memos will be encrypted with.
  @discardableResult func unlockVault(_ pass: String) -> Bool {
    guard !pass.isEmpty else { return false }
    let firstEnc = data.accounts.compactMap(\.secretEnc).first ?? data.identities.compactMap(\.secretEnc).first
    if let enc = firstEnc {
      guard SecretMemo.decrypt(enc, pass: pass) != nil else { return false }
    }
    vaultPass = pass
    return true
  }

  /// Lock the vault now: forget the password; memos show as ciphertext placeholders again.
  func lockVault() { vaultPass = nil }

  var vaultUnlocked: Bool { vaultPass != nil }

  /// Decrypt one account's memo with the in-memory vault password; nil while locked / on failure.
  func memoPlain(of a: Account) -> String? {
    guard let enc = a.secretEnc, let pass = vaultPass else { return nil }
    return SecretMemo.decrypt(enc, pass: pass)
  }

  /// Decrypt one identity's own password with the in-memory vault password; nil while locked / on failure.
  func memoPlain(of i: Identity) -> String? {
    guard let enc = i.secretEnc, let pass = vaultPass else { return nil }
    return SecretMemo.decrypt(enc, pass: pass)
  }
}
