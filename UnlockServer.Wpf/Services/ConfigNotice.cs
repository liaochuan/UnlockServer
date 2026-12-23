using System;

namespace UnlockServer.Services
{
    /// <summary>
    /// 配置迁移/密码保存状态的纯 UI 文案逻辑，不输出任何机密内容。
    /// </summary>
    public static class ConfigNotice
    {
        public static bool IsBenignMigrationMessage(string message)
        {
            if (string.IsNullOrWhiteSpace(message)) return true;
            return message == "未发现旧版配置机密" ||
                message == "旧版配置文件不存在" ||
                message == "旧版配置路径为空，未迁移" ||
                message == "安全存储已有远程凭据，未迁移旧版配置";
        }

        public static string BuildMigrationSuccessNotice(string message)
        {
            string detail = Clean(message);
            if (string.IsNullOrEmpty(detail))
                return "旧版远程凭据已迁移到管理员加密存储，请管理员确认远程解锁正常。";
            return detail + "。请管理员确认远程解锁正常。";
        }

        public static string BuildMigrationFailureNotice(string message)
        {
            string detail = Clean(message);
            if (string.IsNullOrEmpty(detail)) detail = "未知原因";
            return "旧版远程凭据迁移未完成：" + detail +
                "。请以管理员身份运行程序，并检查机密存储文件权限/完整性后重试；原 INI 配置已尽量保留。";
        }

        /// <summary>
        /// 手机配对密钥库损坏/不可信时的统一提示：明确认证已禁用并给出管理员修复/重新配对指引。
        /// </summary>
        public static string BuildPhoneKeyLoadFailureNotice()
        {
            return "手机配对密钥库损坏或不可信，手机认证解锁已禁用。请以管理员身份运行程序，" +
                "检查手机配对密钥库文件权限/完整性后重新配对。";
        }

        public static string BuildPasswordStatusText(bool hasPendingPassword, bool saveFailed, bool hasSavedPassword)
        {
            if (saveFailed) return "密码保存失败，请重试（按 Enter 或移出输入框重新提交）";
            if (hasPendingPassword) return "密码尚未保存：按 Enter 或移出输入框后保存";
            if (hasSavedPassword) return "已保存密码（留空保持不变）";
            return "未保存密码";
        }

        private static string Clean(string message)
        {
            if (string.IsNullOrWhiteSpace(message)) return "";
            string text = message.Replace("\r", " ").Replace("\n", " ").Trim();
            return text.Length > 300 ? text.Substring(0, 300) : text;
        }
    }

    /// <summary>
    /// 手机密钥库加载状态提示状态机：同一失败周期只提示一次；成功重载后清除失败态与待显示提示，
    /// 后续再次失败可重新提示。文案不含任何密钥/配对码。
    /// </summary>
    public sealed class PhoneKeyLoadNoticeState
    {
        private bool _failed;
        private bool _pending;

        public bool HasFailure => _failed;
        public bool HasPendingNotice => _pending;
        public string NoticeText { get; private set; } = "";

        /// <summary>更新加载结果；返回 true 表示刚进入失败态并需要提示一次。</summary>
        public bool Update(bool loadFailed)
        {
            if (!loadFailed)
            {
                _failed = false;
                _pending = false;
                NoticeText = "";
                return false;
            }

            if (_failed) return false;
            _failed = true;
            _pending = true;
            NoticeText = ConfigNotice.BuildPhoneKeyLoadFailureNotice();
            return true;
        }

        /// <summary>取出一次性提示并清除待显示标记；无待显示提示返回 null。</summary>
        public string ConsumeNotice()
        {
            if (!_pending) return null;
            _pending = false;
            return NoticeText;
        }
    }

    /// <summary>
    /// 密码输入的纯状态机：pending 输入只在显式提交成功时清空，失败后保留输入并优先显示失败态。
    /// </summary>
    public sealed class PasswordInputState
    {
        private string _pendingPassword;
        private bool _saveFailed;

        public PasswordInputState(bool hasSavedPassword)
        {
            HasSavedPassword = hasSavedPassword;
        }

        public bool HasSavedPassword { get; private set; }
        public bool HasPending => !string.IsNullOrEmpty(_pendingPassword);
        public string PendingPassword => _pendingPassword;
        public bool SaveFailed => _saveFailed;

        public string StatusText => ConfigNotice.BuildPasswordStatusText(HasPending, _saveFailed, HasSavedPassword);

        public bool SetPending(string password)
        {
            string next = string.IsNullOrEmpty(password) ? null : password;
            if (_pendingPassword == next) return false;
            _pendingPassword = next;
            _saveFailed = false;
            return true;
        }

        public void MarkSaveFailed()
        {
            if (HasPending) _saveFailed = true;
        }

        public void MarkSaved()
        {
            _pendingPassword = null;
            _saveFailed = false;
            HasSavedPassword = true;
        }
    }
}
