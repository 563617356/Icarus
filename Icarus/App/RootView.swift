import SwiftUI

struct RootView: View {
    var body: some View {
        TabView {
            FrameLabView()
                .tabItem { Label("帧解析", systemImage: "square.stack.3d.up") }
            MessageLabView()
                .tabItem { Label("控制消息", systemImage: "list.bullet.rectangle") }
            CipherLabView()
                .tabItem { Label("加密通道", systemImage: "lock") }
            WiFiLabView()
                .tabItem { Label("Wi-Fi", systemImage: "wifi") }
            AboutView()
                .tabItem { Label("关于", systemImage: "info.circle") }
        }
    }
}

/// 统一的小标题样式，避免各页面重复写字体修饰。
struct SectionTitle: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .font(.headline)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 4)
    }
}

/// 等宽代码块容器。
struct CodeBlock: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .font(.system(.footnote, design: .monospaced))
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
            .background(Color.gray.opacity(0.12))
            .cornerRadius(8)
    }
}

struct KeyValueRow: View {
    let key: String
    let value: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(key)
                .font(.footnote)
                .foregroundColor(.secondary)
                .frame(width: 120, alignment: .leading)
            Text(value)
                .font(.system(.footnote, design: .monospaced))
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
