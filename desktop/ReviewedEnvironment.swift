import Foundation
enum ReviewedEnvironment {
    static func message(_ reason:String,language:String) -> String {
        let zh=language=="zh"
        switch reason {
        case "REVIEWED_INSTALLATION_REQUIRED":
            return zh ? "请选择已审阅安装的 runtime.prestart 文件；旧的解释器选择仍保留，但不能代替完整校验。" : "Select runtime.prestart from the reviewed installation. The saved interpreter selection is preserved but cannot replace full verification."
        case "PRESTART_TIMEOUT":
            return zh ? "安装校验超时。保留当前选择并检查安装；未启动 Python。" : "Installation verification timed out. Keep the selection and inspect the installation; Python was not started."
        default:
            return zh ? "所选安装不符合已审阅的绑定或文件清单。保留当前项目和选择；未启动 Python。" : "The installation does not match its reviewed binding or inventory. Current project and selection are preserved; Python was not started."
        }
    }
    static func selected(_ value:[String:Any],path:String) -> Bool {
        value["result"] as? String=="VERIFIED_PRESTART" && value["descriptor"] as? String==path && value["admission"] as? Bool==false
    }
    static func needsMigration(_ settings:[String:String]) -> Bool {
        settings["reviewedDescriptorPath"]==nil && settings["pythonPath"] != nil
    }
}
