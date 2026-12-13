// raycast-secret-purge
// Copyright (C) 2026 Milvintsiss (https://github.com/Milvintsiss)
// SPDX-License-Identifier: GPL-3.0-or-later
// This program is free software under the GNU GPL v3 or later; see LICENSE. It comes with NO WARRANTY.
//
// Removes Raycast (v1, macOS) clipboard-history entries that look like passwords
// or API keys once they are older than N minutes. Everything else is kept.
//
// Self-contained on purpose: SQLCipher and libcrypto are linked statically, the
// Keychain item is read in-process and the key never leaves this process (no
// child process, no argv, no env, no file). Only this binary, identified by its
// code signature, gets "Always Allow" on the Keychain item Raycast/database_key.
//
// Usage:
//   raycast-secret-purge check  [--min-age 60]   read-only, on a temp copy, prints no content
//   raycast-secret-purge list   [--min-age 60]   read-only, on a temp copy, masked previews
//                                                (--shape: show a/A/9 shapes instead of the first 3 characters)
//   raycast-secret-purge purge  [--min-age 60]   deletes matching entries from the live DB
//   raycast-secret-purge audit                   read-only: shapes of short entries that are NOT flagged
//   raycast-secret-purge selftest                checks the detector on built-in samples
// --mode strict (default) also removes short opaque tokens such as "monchat2019" or "Soleil!";
// --mode normal only removes known key formats and high-entropy strings.
// --personal also removes links holding personal data: e-mails (mailto:, in the path or a parameter),
// tel:/sms: numbers and parameters such as email=, last_name=, address=, phone=, CodePostal=.
// Test-only (never touches the Keychain): --test-db PATH --test-passphrase-file PATH

import CryptoKit
import Foundation
import Security

let salt = "yvkwWXzxPPBAqY2tmaKrB*DvYjjMaeEf"
let home = FileManager.default.homeDirectoryForCurrentUser.path
let liveDB = home + "/Library/Application Support/com.raycast.macos/raycast-enc.sqlite"
let backupDir = home + "/Library/Application Support/raycast-secret-purge"

struct Failure: Error, CustomStringConvertible { let description: String }

func fail(_ msg: String) -> Never {
    FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
    exit(1)
}

func stamp() -> String {
    let f = ISO8601DateFormatter()
    f.timeZone = .current
    f.formatOptions = [.withInternetDateTime]
    return f.string(from: Date())
}

// MARK: - Detection

func rx(_ p: String) -> NSRegularExpression { try! NSRegularExpression(pattern: p) }

let urlCredentials = rx(#"(?i)\b[a-z][a-z0-9+.\-]*://[^\s/?#]*:[^\s/?#@]+@"#)

let known: [(String, NSRegularExpression)] = [
    ("private_key", rx(#"-----BEGIN [A-Z ]*PRIVATE KEY-----"#)),
    ("anthropic", rx(#"\bsk-ant-[A-Za-z0-9_\-]{20,}"#)),
    ("openai", rx(#"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}"#)),
    ("github", rx(#"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,})"#)),
    ("gitlab", rx(#"\bglpat-[A-Za-z0-9_\-]{20,}"#)),
    ("slack", rx(#"\bxox[abposr]-[A-Za-z0-9-]{10,}"#)),
    ("aws_access_key", rx(#"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"#)),
    ("google_api", rx(#"\bAIza[0-9A-Za-z_\-]{35}"#)),
    ("stripe", rx(#"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"#)),
    ("npm", rx(#"\bnpm_[A-Za-z0-9]{36}\b"#)),
    ("pypi", rx(#"\bpypi-[A-Za-z0-9_\-]{50,}"#)),
    ("huggingface", rx(#"\bhf_[A-Za-z0-9]{30,}"#)),
    ("sendgrid", rx(#"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"#)),
    ("jwt", rx(#"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"#)),
    // user:password@ in a link, the user possibly an e-mail (jean@example.com:pw@host).
    ("url_credentials", urlCredentials),
    ("bearer_token", rx(#"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{20,}=*"#)),
    ("secret_assignment", rx(#"(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY)[A-Z0-9_]*\s*[=:]\s*['"]?(?!\$\{|\{\{|<|&)[^\s'"]{8,}"#)),
]

// Links without "//": mailto:, tel:...
let schemeLink = rx(#"(?i)^(?:mailto|tel|sms|callto|facetime|facetime-audio|geo|maps|magnet|data|about|file|x-apple[a-z.\-]*):"#)
let emailRx = rx(#"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$"#)
let hostRx = rx(#"(?i)^(?:[a-z0-9-]+\.)+[a-z]{2,24}(?:[/:?#]|$)"#)

// Code identifiers. In strict mode they only count as harmless when they hold no digit.
let identifiers: [NSRegularExpression] = [
    rx(#"^[a-z][a-z0-9]*(?:[A-Z][a-z0-9]+)+$"#),             // camelCase
    rx(#"^[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+$"#),             // PascalCase
    rx(#"^[A-Za-z][A-Za-z0-9]*(?:[_\-.][A-Za-z0-9]+)+$"#),    // snake/kebab/dotted names
]

let notSecret: [NSRegularExpression] = [
    rx(#"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"#), // UUID
    rx(#"^[0-9a-f]{7,40}$"#),                                  // git SHA, md5, sha1
    rx(#"^[\d\s+().:/\-]+$"#),                                 // numbers, dates, phones
    rx(#"^v?\d+(?:\.\d+)+(?:[-+][\w.]+)?$"#),                  // versions
    rx(#"^#?[0-9a-fA-F]{3,8}$"#),                              // colours
    emailRx,                                                   // e-mail
    hostRx,                                                    // host or link without scheme
    rx(#"^[a-z][a-z0-9+.\-]{1,20}:[a-z]+:"#),                  // spotify:track:…, urn:…:
]
let passwordShape = rx(#"^[A-Za-z0-9+/=_\-.~]+$"#)

func matches(_ r: NSRegularExpression, _ s: String) -> Bool {
    r.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil
}

func entropy(_ s: String) -> Double {
    var counts: [Unicode.Scalar: Int] = [:]
    for u in s.unicodeScalars { counts[u, default: 0] += 1 }
    let n = Double(s.unicodeScalars.count)
    return -counts.values.reduce(0) { $0 + Double($1) / n * log2(Double($1) / n) }
}

// Apps whose copies are secrets unless they are a link or an e-mail address
// (for managers that do not mark their copies as concealed).
let passwordManagers = ["1Password", "Bitwarden", "KeePassXC", "KeePassium", "MacPass", "Strongbox", "LastPass",
                        "Enpass", "Dashlane", "Proton Pass", "NordPass", "RoboForm", "Passwords", "Keychain Access"]

func isPasswordManager(_ app: String) -> Bool {
    let name = (app as NSString).lastPathComponent.replacingOccurrences(of: ".app", with: "")
    return passwordManagers.contains { name == $0 || name.hasPrefix($0 + " ") }
}

// MARK: Secrets in link parameters
// Parameters of the query, the fragment and the path (;jsessionid=), names percent-decoded, values
// looked into for nested links or parameters, as is then percent-decoded once, twice...

// Terms that make a parameter sensitive when its name contains them (user_auth_token, new_password...).
let sensitiveParamTerms = ["token", "passw", "passphrase", "pwd", "code", "secret", "credential", "apikey",
                           "authoriz", "signature", "verifier", "bearer", "jwt", "nonce", "session", "sessid"]
// Short terms that count only as a whole word of the name: api_key, privateKey, pass1, but not keyword.
let sensitiveParamWords: Set<String> = ["auth", "key", "keys", "pass", "pw", "sig", "sid", "otp", "pin"]
// Names holding a sensitive term but harmless, compared lowercased and letters only.
let harmlessParamNames: Set<String> = ["countrycode", "passwordreset", "checkemail",
    "langcode", "languagecode", "currencycode", "postcode", "zipcode", "qrcode", "barcode", "codec",
    "promocode", "couponcode", "discountcode", "codechallenge", "codechallengemethod", "tokentype",
    "codepostal", "cp", "codepays", "codelangue", "codecommune", "codeinsee", "codedepartement", "coderegion",
    "codeape", "codenaf", "codepromo", "codereduction"]
let trivialValues: Set<String> = ["true", "false", "yes", "no", "on", "off", "null", "none", "undefined"]
let maxLinkDepth = 10

let urlParameter = rx(#"(^|[?&#;])([^=?&#;]*)=([^&#]*)"#)
let camelBoundary = rx("([a-z])([A-Z])")

func decodeOnce(_ s: String) -> String? {
    guard let d = s.replacingOccurrences(of: "+", with: " ").removingPercentEncoding, d != s else { return nil }
    return d
}

func decodings(_ s: String) -> [String] {
    var out: [String] = [], cur: String? = s
    while let c = cur, out.count < maxLinkDepth { out.append(c); cur = decodeOnce(c) }
    return out
}

func lettersOnly(_ s: String) -> String { String(s.lowercased().unicodeScalars.filter { ("a"..."z").contains($0) }.map(Character.init)) }

func hasSensitiveTerm(_ name: String) -> Bool {
    let lower = name.lowercased()
    if sensitiveParamTerms.contains(where: { lower.contains($0) }) { return true }
    let split = camelBoundary.stringByReplacingMatches(in: name, range: NSRange(name.startIndex..., in: name),
                                                       withTemplate: "$1_$2").lowercased()
    return split.split(whereSeparator: { !("a"..."z").contains($0) }).contains { sensitiveParamWords.contains(String($0)) }
}

func isSensitiveParam(_ name: String) -> Bool {
    let names = decodings(name)
    if names.contains(where: { harmlessParamNames.contains(lettersOnly($0)) }) { return false }
    return names.contains(where: hasSensitiveTerm)
}

// Empty, booleans, masks (***) and code or template placeholders (${token}, "...") are not secrets.
func isTrivialValue(_ v: String) -> Bool {
    let d = decodings(v).last ?? v
    return d.count < 3 || trivialValues.contains(d.lowercased())
        || !d.contains(where: { $0.isLetter || $0.isNumber }) || d.contains(where: { "\"'`<>(){}[]$".contains($0) })
}

// Name of the first parameter for which isHit holds (or user:password@ with credentials), nil if none.
func findParam(_ s: String, depth: Int, credentials: Bool, _ isHit: (String) -> Bool) -> String? {
    for m in urlParameter.matches(in: s, range: NSRange(s.startIndex..., in: s)) {
        let g = { (i: Int) in String(s[Range(m.range(at: i), in: s)!]) }
        // At the top level a bare name=value is not a link parameter; its value is still looked into.
        let isParam = depth > 0 || !g(1).isEmpty
        let value = g(3)
        if isParam && isHit(g(2)) && !isTrivialValue(value) { return g(2) }
        var cur: String? = value, level = depth
        while let c = cur, level < maxLinkDepth {
            if credentials && matches(urlCredentials, c) { return "user:password@" }
            if let found = findParam(c, depth: level + 1, credentials: credentials, isHit) { return found }
            cur = decodeOnce(c); level += 1
        }
    }
    return nil
}

// A word of the text that is a link with a sensitive parameter (?token=, #access_token=, ;jsessionid=,
// ?redirect=https%3A%2F%2F...%3Fpassword%3D...).
func linkSecret(_ text: String) -> String? {
    for word in text.split(whereSeparator: { $0.isWhitespace })
        where word.contains("=") && word.contains(where: { "?#;".contains($0) }) {
        if let name = findParam(String(word), depth: 0, credentials: true, isSensitiveParam) { return name }
    }
    return nil
}

// MARK: Personal data in links (--personal)

var personal = false

// Terms that make a parameter personal when its name contains them (user_email, last_name, ip_address...).
let personalParamTerms = ["mail", "login", "phone", "addr", "adress", "name", "prenom", "postal", "postcode", "zipcode"]
// Short terms that count only as a whole word of the name.
let personalParamWords: Set<String> = ["tel", "mobile", "street", "zip", "nom", "pseudo"]
// Names holding a personal term but harmless, compared lowercased and letters only.
let harmlessPersonalNames: Set<String> = ["listname", "checkemail", "filename", "hostname", "pathname", "servername",
    "domainname", "appname", "packagename", "sheetname", "tabname", "fieldname", "eventname", "classname",
    "typename", "mailbox"]

// An e-mail, its @ possibly percent-encoded, not starting in the middle of a word.
let emailInLink = try! NSRegularExpression(pattern:
    #"(?<![\p{L}\p{N}._+\-])[\p{L}\p{N}._+\-]{1,64}(?:@|%40)[\p{L}\p{N}\-]{1,63}(?:\.[\p{L}\p{N}\-]{1,63}){0,8}\.(\p{L}{2,24})"#)
// logo@2x.png is a file name, not an e-mail.
let fileExtensions: Set<String> = ["png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "pdf", "js", "css", "html"]
let phoneLink = rx(#"(?i)\b(?:tel|sms|callto):\+?[\d\s().\-]{6,}"#)

func isPersonalParam(_ name: String) -> Bool {
    let names = decodings(name)
    if names.contains(where: { harmlessPersonalNames.contains(lettersOnly($0)) }) { return false }
    return names.contains { n in
        let lower = n.lowercased()
        if personalParamTerms.contains(where: { lower.contains($0) }) { return true }
        let split = camelBoundary.stringByReplacingMatches(in: n, range: NSRange(n.startIndex..., in: n),
                                                           withTemplate: "$1_$2").lowercased()
        return split.split(whereSeparator: { !("a"..."z").contains($0) }).contains { personalParamWords.contains(String($0)) }
    }
}

let urlUserInfo = rx(#"://[^\s/?#]*@"#)

func hasEmail(_ text: String) -> Bool {
    // The user@ of ssh://git@github.com is a login, not an e-mail.
    let s = urlUserInfo.stringByReplacingMatches(in: text, range: NSRange(text.startIndex..., in: text), withTemplate: "://")
    return emailInLink.matches(in: s, range: NSRange(s.startIndex..., in: s)).contains { m in
        !fileExtensions.contains(String(s[Range(m.range(at: 1), in: s)!]).lowercased())
    }
}

// What personal data a link of the text holds: a parameter name, "e-mail" or "phone". A bare e-mail
// address copied on its own is not a link and is kept.
func linkPersonal(_ text: String) -> String? {
    for sub in text.split(whereSeparator: { $0.isWhitespace }) {
        let word = String(sub), lower = word.lowercased()
        let isLink = word.contains("://") || ["mailto:", "tel:", "sms:", "callto:"].contains { lower.hasPrefix($0) }
            || (word.contains("=") && word.contains(where: { "?#;".contains($0) }))
        guard isLink else { continue }
        if let name = findParam(word, depth: 0, credentials: false, isPersonalParam) { return name }
        for d in decodings(word) {
            if hasEmail(d) { return "e-mail" }
            if matches(phoneLink, d) { return "phone" }
        }
    }
    return nil
}

var strict = true

func classify(_ text: String, app: String = "") -> String? {
    if text.isEmpty { return nil }
    if linkSecret(text) != nil { return "link_secret_param" }
    for (name, r) in known where matches(r, text) { return name }
    if personal && linkPersonal(text) != nil { return "link_personal" }
    let s = text.trimmingCharacters(in: .whitespacesAndNewlines)
    let isLink = s.contains("://") || matches(schemeLink, s) || matches(emailRx, s) || matches(hostRx, s)
    if isPasswordManager(app) && !isLink && !s.isEmpty { return "password_manager" }
    let sc = s.unicodeScalars
    if sc.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) }) { return nil }
    if s.contains("://") || matches(schemeLink, s) || ["/", "~", "./", "../", "www."].contains(where: { s.hasPrefix($0) }) { return nil }
    if notSecret.contains(where: { matches($0, s) }) { return nil }
    let hasDigit = sc.contains { CharacterSet.decimalDigits.contains($0) }
    if identifiers.contains(where: { matches($0, s) }) && (!strict || !hasDigit) { return nil }
    let lower = sc.contains { CharacterSet.lowercaseLetters.contains($0) }
    let upper = sc.contains { CharacterSet.uppercaseLetters.contains($0) }
    let digit = sc.contains { CharacterSet.decimalDigits.contains($0) }
    let symbol = sc.contains { !CharacterSet.alphanumerics.contains($0) }
    let letter = sc.contains { CharacterSet.letters.contains($0) }
    let realSymbol = sc.contains { !CharacterSet.alphanumerics.contains($0) && !"-_.".unicodeScalars.contains($0) }
    guard letter && (digit || (strict && realSymbol)) else { return nil }
    let n = sc.count, h = entropy(s)
    let classes = [lower, upper, digit, symbol].filter { $0 }.count
    if (8...64).contains(n) && classes >= 3 && h >= 2.8 { return "password_like" }
    if (20...512).contains(n) && matches(passwordShape, s) && h >= 3.5 { return "key_like" }
    // Code and templates (calls, {PLACEHOLDER}, lists) are not opaque tokens.
    let codeLike = s.contains { "(){}[]<>,;\"'`".contains($0) }
    if strict && !codeLike && (6...128).contains(n) { return "opaque_token" }
    return nil
}

var showShape = false

// Character classes only (a/A/9, symbols kept): enough to judge a match without seeing it.
func shape(_ t: String) -> String {
    String(t.trimmingCharacters(in: .whitespacesAndNewlines).prefix(80).map { c -> Character in
        if c.isNewline { return "⏎" }
        if c.isNumber { return "9" }
        if c.isUppercase { return "A" }
        if c.isLetter { return "a" }
        return c
    })
}

func mask(_ t: String) -> String {
    if showShape { return shape(t) }
    let s = t.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "\n", with: " ")
    return "\(s.prefix(3))… (\(s.count) chars)"
}

// MARK: - Key

func keychainPassphrase() -> String {
    let q: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "Raycast",
        kSecAttrAccount as String: "database_key",
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var out: CFTypeRef?
    let st = SecItemCopyMatching(q as CFDictionary, &out)
    guard st == errSecSuccess, let data = out as? Data, let raw = String(data: data, encoding: .utf8) else {
        let why = SecCopyErrorMessageString(st, nil) as String? ?? "status \(st)"
        fail("Could not read Keychain item Raycast/database_key: \(why)")
    }
    let digest = SHA256.hash(data: Data((raw.trimmingCharacters(in: .whitespacesAndNewlines) + salt).utf8))
    return digest.map { String(format: "%02x", $0) }.joined()
}

// MARK: - SQLCipher

final class DB {
    private var h: OpaquePointer?

    init(path: String, passphrase: String) throws {
        // Must already exist: never create an empty database in Raycast's folder.
        // CREATE is still needed so that ATTACH can create the backup file.
        guard FileManager.default.fileExists(atPath: path) else { throw Failure(description: "no database at \(path)") }
        guard sqlite3_open_v2(path, &h, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil) == SQLITE_OK else {
            throw Failure(description: "cannot open \(path)")
        }
        let k = Array(passphrase.utf8)
        _ = k.withUnsafeBytes { sqlite3_key(h, $0.baseAddress, Int32($0.count)) }
        sqlite3_busy_timeout(h, 15000)
        do { _ = try rows("SELECT count(*) FROM sqlite_master") } catch {
            throw Failure(description: "Decryption failed (\(error)). Raycast v2 uses another format; this tool is for v1.")
        }
    }

    deinit { sqlite3_close_v2(h) }

    func rows(_ sql: String) throws -> [[String: String]] {
        var st: OpaquePointer?
        guard sqlite3_prepare_v2(h, sql, -1, &st, nil) == SQLITE_OK else { throw err() }
        defer { sqlite3_finalize(st) }
        var out: [[String: String]] = []
        while true {
            let rc = sqlite3_step(st)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { throw err() }
            var row: [String: String] = [:]
            for i in 0..<sqlite3_column_count(st) {
                let name = String(cString: sqlite3_column_name(st, i))
                if let t = sqlite3_column_text(st, i) { row[name] = String(cString: t) }
            }
            out.append(row)
        }
        return out
    }

    func exec(_ sql: String) throws {
        guard sqlite3_exec(h, sql, nil, nil, nil) == SQLITE_OK else { throw err() }
    }

    func changes() -> Int { Int(sqlite3_changes(h)) }

    private func err() -> Failure { Failure(description: String(cString: sqlite3_errmsg(h))) }
}

func sqlQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "''") + "'" }

struct Hit { let id: Int; let kind: String; let at: String; let app: String; let text: String }

func ageCondition(_ cols: Set<String>, _ minutes: Int) -> String {
    // Added to the clipboard AND last copied more than `minutes` ago.
    let cutoff = "strftime('%Y-%m-%d %H:%M:%f', 'now', '-\(minutes) minutes')"
    let stamps = ["createdAt", "lastModifiedAt"].filter { cols.contains($0) }
    guard !stamps.isEmpty else { return "0" }
    var w = stamps.map { "\($0) < \(cutoff)" }.joined(separator: " AND ")
    if cols.contains("pinned") { w += " AND (pinned IS NULL OR pinned = 0)" }
    if cols.contains("category") { w += " AND (category IS NULL OR category IN ('text', 'link'))" }
    return w
}

func columns(_ db: DB) throws -> Set<String> {
    let c = Set(try db.rows("PRAGMA table_info(clipboard)").compactMap { $0["name"] })
    guard c.contains("id"), c.contains("text") else {
        throw Failure(description: "No usable 'clipboard' table: this Raycast version is not supported.")
    }
    return c
}

func candidates(_ db: DB, _ minutes: Int) throws -> [Hit] {
    let cols = try columns(db)
    let stampCol = cols.contains("lastModifiedAt") ? "lastModifiedAt" : "createdAt"
    let want = ["id", "text", "textContent", "applicationPath", stampCol].filter { cols.contains($0) }
    let rows = try db.rows("SELECT \(want.joined(separator: ", ")) FROM clipboard WHERE \(ageCondition(cols, minutes))")
    return rows.compactMap { r in
        let text = r["textContent"].flatMap { $0.isEmpty ? nil : $0 } ?? r["text"] ?? ""
        guard let kind = classify(text, app: r["applicationPath"] ?? ""), let id = Int(r["id"] ?? "") else { return nil }
        let app = ((r["applicationPath"] ?? "") as NSString).lastPathComponent
        return Hit(id: id, kind: kind, at: r[stampCol] ?? "?", app: app.isEmpty ? "?" : app, text: text)
    }
}

func summary(_ hits: [Hit]) -> String {
    var by: [String: Int] = [:]
    for h in hits { by[h.kind, default: 0] += 1 }
    return by.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " ")
}

let dbFiles = ["", "-wal", "-shm"]

func withTempCopy<T>(_ src: String, _ body: (String) throws -> T) throws -> T {
    let fm = FileManager.default
    let dir = fm.temporaryDirectory.appendingPathComponent("rsp-" + UUID().uuidString).path
    try fm.createDirectory(atPath: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(atPath: dir) }
    for ext in dbFiles where fm.fileExists(atPath: src + ext) {
        try fm.copyItem(atPath: src + ext, toPath: dir + "/db.sqlite" + ext)
    }
    return try body(dir + "/db.sqlite")
}

// MARK: - Commands

func check(_ path: String, _ pass: String, _ minutes: Int) throws {
    try withTempCopy(path) { copy in
        let db = try DB(path: copy, passphrase: pass)
        print("Decryption: OK")
        let cols = try columns(db)
        print("clipboard columns:", cols.sorted().joined(separator: ", "))
        let triggers = try db.rows("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='clipboard'")
        print("clipboard triggers:", triggers.isEmpty ? "none" : triggers.compactMap { $0["name"] }.joined(separator: ", "))
        print("clipboard rows:", try db.rows("SELECT count(*) AS n FROM clipboard").first?["n"] ?? "?")
        if cols.contains("createdAt") && cols.contains("lastModifiedAt") {
            let odd = try db.rows("SELECT count(*) AS n FROM clipboard WHERE lastModifiedAt < createdAt").first?["n"] ?? "?"
            print("rows last copied before being added (should be 0):", odd)
        }
        print("mode:", strict ? "strict" : "normal")
        let hits = try candidates(db, minutes)
        print("Would remove (older than \(minutes) min): \(hits.count) \(summary(hits))")
    }
}

func list(_ path: String, _ pass: String, _ minutes: Int) throws {
    try withTempCopy(path) { copy in
        let db = try DB(path: copy, passphrase: pass)
        for h in try candidates(db, minutes) {
            // For links, the name of the parameter at fault: enough to judge, the value stays hidden.
            let param = (linkSecret(h.text) ?? (personal ? linkPersonal(h.text) : nil)).map { "[\($0)] " } ?? ""
            print(String(h.id).leftPad(7), h.at, h.kind.rightPad(18), h.app.rightPad(24), param + mask(h.text))
        }
    }
}

// Shapes of the short text entries that are NOT flagged, to spot missed secrets.
func audit(_ path: String, _ pass: String) throws {
    try withTempCopy(path) { copy in
        let db = try DB(path: copy, passphrase: pass)
        let cols = try columns(db)
        let content = cols.contains("textContent") ? "COALESCE(NULLIF(textContent, ''), text)" : "text"
        let app = cols.contains("applicationPath") ? "applicationPath" : "''"
        let cat = cols.contains("category") ? " WHERE category IS NULL OR category IN ('text', 'link')" : ""
        var kept = 0
        var paramNames: [String: Int] = [:]
        for r in try db.rows("SELECT id, \(content) AS t, \(app) AS app FROM clipboard\(cat) ORDER BY id DESC") {
            let t = r["t"] ?? ""
            guard classify(t, app: r["app"] ?? "") == nil else { continue }
            kept += 1
            for word in t.split(whereSeparator: { $0.isWhitespace }) where word.contains("=") && word.contains("?") {
                let w = String(word)
                for m in urlParameter.matches(in: w, range: NSRange(w.startIndex..., in: w)) where m.range(at: 1).length > 0 {
                    paramNames[decodings(String(w[Range(m.range(at: 2), in: w)!])).last ?? "", default: 0] += 1
                }
            }
            let s = t.trimmingCharacters(in: .whitespacesAndNewlines)
            guard s.count <= 64, !s.contains("\n") else { continue }
            let appName = ((r["app"] ?? "") as NSString).lastPathComponent
            print((r["id"] ?? "?").leftPad(7), appName.rightPad(24), shape(s))
        }
        print("not flagged: \(kept) text/link entries (only single-line ones up to 64 chars are shown)")
        // Names only, values hidden: a secret behind a name the detector does not know shows here.
        print("link parameter names in them:", paramNames.sorted { $0.key < $1.key }.map { "\($0.key)×\($0.value)" }.joined(separator: " "))
    }
}

func purge(_ path: String, _ pass: String, _ minutes: Int) throws {
    let db = try DB(path: path, passphrase: pass)
    let hits = try candidates(db, minutes)
    guard !hits.isEmpty else { print(stamp(), "nothing to remove"); return }
    let fm = FileManager.default
    try fm.createDirectory(atPath: backupDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let backup = backupDir + "/raycast-enc.backup.sqlite"
    for ext in dbFiles + ["-journal"] { try? fm.removeItem(atPath: backup + ext) }
    // Encrypted safety copy (same key), removed again once the live DB checks out.
    try db.exec("ATTACH DATABASE \(sqlQuote(backup)) AS bak KEY \(sqlQuote(pass)); SELECT sqlcipher_export('bak'); DETACH DATABASE bak;")
    try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: backup)
    let ids = hits.map { String($0.id) }.joined(separator: ",")
    let cols = try columns(db)
    try db.exec("PRAGMA secure_delete = ON")
    try db.exec("BEGIN IMMEDIATE")
    do {
        // Re-check age/pin in the DELETE itself: an entry copied again meanwhile is spared.
        try db.exec("DELETE FROM clipboard WHERE id IN (\(ids)) AND \(ageCondition(cols, minutes))")
        let removed = db.changes()
        try db.exec("COMMIT")
        let ok = try db.rows("PRAGMA quick_check").first?.values.first == "ok"
        if ok {
            for ext in dbFiles + ["-journal"] { try? fm.removeItem(atPath: backup + ext) }
            print(stamp(), "removed \(removed): \(summary(hits))")
        } else {
            print(stamp(), "removed \(removed), but quick_check failed: backup kept at \(backup)")
            exit(2)
        }
    } catch {
        try? db.exec("ROLLBACK")
        throw error
    }
}

func selftest() {
    let r = { (n: Int) in String((0..<n).map { _ in "aB3xY9kQ".randomElement()! }) }
    let cases: [(String, String?)] = [
        ("open.spotify.com/track/4uLU6hMCjMI75M1A2tKUQC", nil), ("spotify:track:4uLU6hMCjMI75M1A2tKUQC", nil),
        ("github.com/foo/bar", nil), ("Bonjour, on se voit demain ?", nil), ("myVariableName2", "password_like"),
        ("flutter_local_notifications", nil), ("550e8400-e29b-41d4-a716-446655440000", nil),
        ("a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6a7b8c9d0", nil), ("v2.3.10", nil), ("06 12 34 56 78", nil),
        ("someone@example.com", nil), ("/Users/foo/app/main.dart", nil), ("https://x.com/a?b=1", nil),
        ("Tr0ub4dor&3xQ!", "password_like"), ("Summer2024!x", "password_like"),
        ("ghp_" + r(36), "github"), ("sk-ant-api03-" + r(40), "anthropic"), ("TOKEN=abcDEF123456", "secret_assignment"),
        ("AKIA" + "ABCDEFGHIJ234567", "aws_access_key"), ("-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "private_key"),
        (String((0..<64).map { _ in "0123456789abcdef".randomElement()! }), "key_like"),
        ("monchat2019", "opaque_token"), ("Soleil!", "opaque_token"), ("hunter2", "opaque_token"),
        ("monChat2019", "password_like"), ("{PROJECT_NAME}", nil), ("add_item_to_list(item_name,", nil), ("Raycast", nil), ("bonjour", nil), ("my-server", nil),
        ("postgres://app:S3cretPw@db.example.com/prod", "url_credentials"),
        ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345", "bearer_token"),
        // Links.
        ("https://jean@example.com:hunter2@staging.example.com/", "url_credentials"),
        ("https://example.com/?r=https%3A%2F%2Fuser%3Ahunter2%40example.org%2F", "link_secret_param"),
        ("https://example.com/account/?&user_auth_token=abc123#reviews", "link_secret_param"),
        ("https://graph.facebook.com/oauth/access_token_info?access_token=EAAB12", "link_secret_param"),
        ("https://example.com/my-account/customer-logout/?_wpnonce=a1b2c3", "link_secret_param"),
        ("https://example.com/wp-login.php?action=rp&key=R3s3tK3y&login=jean", "link_secret_param"),
        ("https://b.s3.amazonaws.com/a.jpg?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=ab12cd34", "link_secret_param"),
        ("https://example.com/callback#access_token=abc&token_type=bearer", "link_secret_param"),
        ("https://example.com/callback?code=4%2F0Ab&state=xyz", "link_secret_param"),
        ("https://example.com/app;jsessionid=ABC123?page=2", "link_secret_param"),
        ("https://example.com/?api%5Fkey=abc123", "link_secret_param"),
        ("https://example.com/?r=https%3A%2F%2Fexample.org%2F%3Fpassword%3Dpa%2526s%26ok%3D1", "link_secret_param"),
        ("https://example.com/?r=" + "https%3A%2F%2Fexample.org%2Fcb%3Ftoken%3Dabc".replacingOccurrences(of: "%", with: "%25"), "link_secret_param"),
        ("https://site.example/a=b?token=abc123", "link_secret_param"),
        ("https://us02web.zoom.us/j/8512345678?pwd=Xy12abCD34", "link_secret_param"),
        ("voir https://example.com/reset?otp=482913 avant midi", "link_secret_param"),
        ("https://example.com/wp-login.php?redirect_to=https%3A%2F%2Fexample.com", nil),
        ("https://example.com/my-account/?password-reset=true", nil),
        ("https://example.com/?token=&email=&q=", nil), ("https://example.com/?country_code=FR&countryCode=FR", nil),
        ("https://example.com/?keywords=bmx+park&authuser=0", nil), ("https://youtu.be/dQw4w9WgXcQ?si=AbCdEf12", nil),
        ("https://accounts.example.com/auth?response_type=code&code_challenge=E9Melhoa&code_challenge_method=S256", nil),
        ("fetch(base + \"?token=\" + t)", nil), ("https://example.com/?token=${TOKEN}", nil),
        ("for (i=0; i<n; i++) { code = 1 }", nil), ("https://example.fr/agences/?CodePostal=75011&Ville=Paris", nil), ("https://maps.google.com/@48.85,2.35,15z/data=!3m1!4b1", nil),
    ]
    var bad = 0
    let pm = "/Applications/Bitwarden.app"
    for (input, want) in [("correct horse battery staple", "password_manager"), ("someone@example.com", nil)]
        where classify(input, app: pm) != want {
        bad += 1
        print("MISMATCH (password manager)", mask(input))
    }
    // --personal; without it these are all kept.
    let personalCases: [(String, String?)] = [
        ("https://example.com/api/v1/user?ID=42&first_name=Jean&last_name=Dupont", "link_personal"),
        ("mailto:jean@example.com?subject=Spot", "link_personal"),
        ("https://example.com/users/jean%40example.com/profile", "link_personal"),
        ("https://example.com/?q=jean%2540example.com&lang=fr", "link_personal"),
        ("https://example.com/spot/#contact:jean@exämple.fr", "link_personal"),
        ("tel:+12025550143", "link_personal"), ("https://example.com/?link=tel%3A%2B12025550143", "link_personal"),
        ("https://maps.google.com/?daddr=1+rue+Exemple+Paris&saddr=Lyon", "link_personal"),
        ("https://example.com/?nom=Dupont&prenom=Jean&pseudo=JeanD", "link_personal"),
        ("https://example.fr/agences/?CodePostal=75011&Ville=Paris", "link_personal"),
        ("https://example.com/img/logo@2x.png", nil), ("https://example.com/@jean", nil),
        ("ssh://git@github.com/foo/bar.git", nil), ("https://example.com/?listname=Parks", nil),
        ("https://example.com/download?filename=report.pdf", nil), ("someone@example.com", nil),
        ("https://example.com/?email=&q=", nil), ("https://youtu.be/dQw4w9WgXcQ?si=AbCdEf12", nil),
    ]
    for (input, want) in personalCases {
        personal = false
        let off = classify(input)
        personal = true
        let on = classify(input)
        personal = false
        if on != want || off != nil {
            bad += 1
            print("MISMATCH (--personal)", input, "got", on ?? "nil", "without option", off ?? "nil", "want", want ?? "nil")
        }
    }
    for (input, want) in cases where classify(input) != want {
        bad += 1
        print("MISMATCH", mask(input), "got", classify(input) ?? "nil", "want", want ?? "nil")
    }
    print(bad == 0 ? "selftest: all \(cases.count + personalCases.count + 2) cases ok" : "selftest: \(bad) failures")
    exit(bad == 0 ? 0 : 1)
}

extension String {
    func leftPad(_ n: Int) -> String { String(repeating: " ", count: max(0, n - count)) + self }
    func rightPad(_ n: Int) -> String { self + String(repeating: " ", count: max(0, n - count)) }
}

// MARK: - Main

var args = Array(CommandLine.arguments.dropFirst())
func option(_ name: String) -> String? {
    guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
    let v = args[i + 1]
    args.removeSubrange(i...(i + 1))
    return v
}
guard let minutes = Int(option("--min-age") ?? "60"), minutes >= 0 else { fail("--min-age must be whole minutes") }
if let i = args.firstIndex(of: "--shape") { showShape = true; args.remove(at: i) }
if let i = args.firstIndex(of: "--personal") { personal = true; args.remove(at: i) }
switch option("--mode") ?? "strict" {
case "strict": strict = true
case "normal": strict = false
default: fail("--mode must be strict or normal")
}
let testDB = option("--test-db"), testPass = option("--test-passphrase-file")
guard let command = args.first, args.count == 1 else {
    fail("usage: raycast-secret-purge check|list|purge|audit|selftest [--min-age MINUTES] [--mode strict|normal] [--personal]")
}
if command == "selftest" { selftest() }

// Test mode never reads the Keychain, so the Raycast key is only ever used on Raycast's own file.
let path: String, pass: String
switch (testDB, testPass) {
case (nil, nil):
    path = liveDB
    pass = keychainPassphrase()
case let (db?, pf?):
    path = db
    pass = ((try? String(contentsOfFile: pf, encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
default:
    fail("--test-db and --test-passphrase-file go together")
}

do {
    switch command {
    case "check": try check(path, pass, minutes)
    case "list": try list(path, pass, minutes)
    case "purge": try purge(path, pass, minutes)
    case "audit": try audit(path, pass)
    default: fail("unknown command \(command)")
    }
} catch {
    fail("\(stamp()) error: \(error)")
}
