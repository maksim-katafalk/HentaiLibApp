import Foundation
import CryptoKit

// An OAuth iOS client ID identifies the installed app and is public configuration.
enum GoogleClient {
    // 0.1.0–0.1.1 could save the MangaLib client as either the linked ID or an override.
    static func isLegacy(_ value:String) -> Bool {
        let id = value.trimmingCharacters(in:.whitespacesAndNewlines)
        guard !id.isEmpty,id.utf8.count <= 256 else { return false }
        let digest = SHA256.hash(data:Data(id.utf8))
        return Data(digest).base64EncodedString() == "0DBzFKgz7RwhzrzyFdFSxg0p2XRmbbt89zzMTXKFH2M="
    }
    static func validated(_ value:String?) -> String? {
        guard let value else { return nil }
        let id = value.trimmingCharacters(in:.whitespacesAndNewlines)
        guard id.utf8.count <= 256,!isLegacy(id),
              id.range(of:"^[0-9]+-[A-Za-z0-9_-]+[.]apps[.]googleusercontent[.]com$",options:.regularExpression) != nil else { return nil }
        return id
    }
    static var builtIn:String? {
        validated(Bundle.main.object(forInfoDictionaryKey:"GIDClientID") as? String)
    }
    static func choose(linked:String,custom:String) -> String? {
        validated(linked) ?? validated(custom) ?? builtIn
    }
    static func shouldRefresh(status:Int, method:String, alreadyRetried:Bool) -> Bool {
        status == 401 && method == "GET" && !alreadyRetried
    }
}
#if GOOGLE_CLIENT_TESTS
@main enum GoogleClientChecks {
    static func main() {
        let sample = "123456789-test.apps.googleusercontent.com"
        let legacy = "514053753144-07540dlk8t74rt6t710papa84oetu1qh.apps.googleusercontent.com"
        precondition(GoogleClient.isLegacy(legacy))
        precondition(GoogleClient.validated("  \(legacy)\n") == nil)
        precondition(GoogleClient.choose(linked:legacy,custom:sample) == sample)
        precondition(GoogleClient.choose(linked:"",custom:legacy) == nil)
        if let configured = CommandLine.arguments.dropFirst().first, !configured.isEmpty {
            precondition(GoogleClient.validated(configured) == configured,"Expected a dedicated HentaiLib iOS client")
        }
        precondition(GoogleClient.validated("  \(sample)\n") == sample)
        precondition(GoogleClient.validated("") == nil)
        precondition(GoogleClient.validated("secret") == nil)
        precondition(GoogleClient.validated(sample+"/bad") == nil)
        precondition(GoogleClient.choose(linked:"",custom:sample) == sample)
        precondition(GoogleClient.choose(linked:sample,custom:"") == sample)
        precondition( GoogleClient.shouldRefresh(status:401,method:"GET",alreadyRetried:false))
        for (code,method,done) in [(401,"PATCH",false),(401,"POST",false),(403,"GET",false),(401,"GET",true)] {
            precondition(!GoogleClient.shouldRefresh(status:code,method:method,alreadyRetried:done))
        }
        print("Google client configuration checks passed")
    }
}
#endif
