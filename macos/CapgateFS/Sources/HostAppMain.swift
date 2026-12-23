import AppKit
import FSKit

/// Host application container required by macOS App Extensions so `CapgateFS.appex`
/// registers with LaunchServices and appears under System Settings -> File System Extensions.
@main
struct CapgateFSHostApp {
    static func main() {
        let args = CommandLine.arguments
        if args.contains("--check") {
            let sema = DispatchSemaphore(value: 0)
            var installed = false
            var enabled = false
            FSClient.shared.fetchInstalledExtensions { exts, err in
                if let exts = exts {
                    for ext in exts where ext.bundleIdentifier == "dev.capgate.fs" {
                        installed = true
                        enabled = ext.isEnabled
                    }
                } else if let err = err {
                    fputs("error: \(err)\n", stderr)
                }
                sema.signal()
            }
            _ = sema.wait(timeout: .now() + .seconds(5))
            print("installed=\(installed) enabled=\(enabled)")
            return
        }
        if args.contains("--open-settings") || args.count <= 1 {
            if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") {
                NSWorkspace.shared.open(url)
                RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.5))
            }
        }
    }
}
