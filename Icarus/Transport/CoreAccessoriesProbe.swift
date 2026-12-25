import Foundation
import ObjectiveC

/// `+[ICPCoreAccessoriesProbe inspect]` @0x100004000 的逐指令还原。
///
/// 原版（Objective-C 类方法，位于主程序 `ICPCoreAccessoriesProbe`）：
///
/// ```objc
/// + (NSDictionary *)inspect {
///     NSBundle *bundle = [NSBundle bundleWithPath:
///         @"/System/Library/PrivateFrameworks/CoreAccessories.framework"];
///     NSError *error = nil;
///     BOOL loaded = bundle.isLoaded;
///     if (bundle && !loaded) { loaded = [bundle loadAndReturnError:&error]; }
///     Class cls = NSClassFromString(@"ACCTransportClient");
///     SEL shared = NSSelectorFromString(@"sharedClient");
///     SEL createConnection = NSSelectorFromString(@"createConnectionWithType:andIdentifier:");
///     SEL createEndpoint = NSSelectorFromString(@"createEndpointWithTransportType:andProtocol:andIdentifier:"
///                                              @"andDataOutHandler:forConnectionWithUUID:publishConnection:");
///     return @{
///         @"frameworkLoaded": @(loaded),
///         @"classAvailable": @(cls != nil),
///         @"sharedClientAvailable": @(class_getClassMethod(cls, shared) != NULL),
///         @"connectionMethodAvailable": @(class_getClassMethod(cls, createConnection) != NULL),
///         @"endpointMethodAvailable": @(class_getInstanceMethod(cls, createEndpoint) != NULL),
///         @"loadError": error.localizedDescription ?: @"",
///     };
/// }
/// ```
///
/// 字符串常量地址（CFString，`__cfstring`）：
/// - 0x100292b50 框架路径、0x100292b70 `ACCTransportClient`
/// - 0x100292b90 `sharedClient`、0x100292bb0 `createConnectionWithType:andIdentifier:`
/// - 0x100292bd0 `createEndpointWithTransportType:andProtocol:andIdentifier:andDataOutHandler:forConnectionWithUUID:publishConnection:`
/// - 键名 0x100292bf0 `frameworkLoaded`、0x100292c10 `classAvailable`、0x100292c30 `sharedClientAvailable`、
///   0x100292c50 `connectionMethodAvailable`、0x100292c70 `endpointMethodAvailable`、0x100292c90 `loadError`。
///
/// 该探测只读取框架/类/方法是否存在，不调用任何私有 API，因此可安全编译进公开工程。
enum CoreAccessoriesProbe {
    static let frameworkPath = "/System/Library/PrivateFrameworks/CoreAccessories.framework"
    static let clientClassName = "ACCTransportClient"
    static let sharedClientSelectorName = "sharedClient"
    static let createConnectionSelectorName = "createConnectionWithType:andIdentifier:"
    static let createEndpointSelectorName =
        "createEndpointWithTransportType:andProtocol:andIdentifier:andDataOutHandler:forConnectionWithUUID:publishConnection:"

    static let frameworkLoadedKey = "frameworkLoaded"
    static let classAvailableKey = "classAvailable"
    static let sharedClientAvailableKey = "sharedClientAvailable"
    static let connectionMethodAvailableKey = "connectionMethodAvailable"
    static let endpointMethodAvailableKey = "endpointMethodAvailable"
    static let loadErrorKey = "loadError"

    static func inspect() -> [String: Any] {
        var frameworkLoaded = false
        var loadError: String = ""

        if let bundle = Bundle(path: frameworkPath) {
            if bundle.isLoaded {
                frameworkLoaded = true
            } else {
                do {
                    try bundle.loadAndReturnError()
                    frameworkLoaded = true
                } catch {
                    loadError = error.localizedDescription
                }
            }
        }

        let cls: AnyClass? = NSClassFromString(clientClassName)
        let sharedSelector = NSSelectorFromString(sharedClientSelectorName)
        let connectionSelector = NSSelectorFromString(createConnectionSelectorName)
        let endpointSelector = NSSelectorFromString(createEndpointSelectorName)

        var sharedClientAvailable = false
        var connectionMethodAvailable = false
        var endpointMethodAvailable = false
        if let cls {
            sharedClientAvailable = class_getClassMethod(cls, sharedSelector) != nil
            connectionMethodAvailable = class_getClassMethod(cls, connectionSelector) != nil
            endpointMethodAvailable = class_getInstanceMethod(cls, endpointSelector) != nil
        }

        return [
            frameworkLoadedKey: NSNumber(value: frameworkLoaded),
            classAvailableKey: NSNumber(value: cls != nil),
            sharedClientAvailableKey: NSNumber(value: sharedClientAvailable),
            connectionMethodAvailableKey: NSNumber(value: connectionMethodAvailable),
            endpointMethodAvailableKey: NSNumber(value: endpointMethodAvailable),
            loadErrorKey: loadError,
        ]
    }
}
