using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization.Json;
using UnlockServer.Models;

namespace UnlockServer.Services
{
    /// <summary>
    /// 配置服务 - 非敏感设置读写 INI，远程机密读写 SecretStore。
    /// </summary>
    public class ConfigService
    {
        private static ConfigService _instance;
        public static ConfigService Instance => _instance ?? (_instance = new ConfigService());

        private readonly SecretStore _secretStore;

        public bool SecretMigrationSucceeded { get; private set; }
        public bool SecretMigrationFailed { get; private set; }
        public string SecretMigrationMessage { get; private set; } = "";

        private ConfigService()
        {
            _secretStore = new SecretStore();
        }

        /// <summary>
        /// 加载所有配置：先读非敏感 INI，迁移旧版机密，再从 SecretStore 加载运行时远程配置。
        /// </summary>
        public AppSettings LoadSettings()
        {
            var settings = new AppSettings();
            SecretMigrationSucceeded = false;
            SecretMigrationFailed = false;
            SecretMigrationMessage = "";

            try
            {
                ReadNonSensitiveSettings(settings);

                try
                {
                    string migrationMessage;
                    if (_secretStore.TryMigrateFromLegacyIni(OperateIniFile.IniFileName, out migrationMessage))
                    {
                        SecretMigrationSucceeded = true;
                        SecretMigrationMessage = migrationMessage ?? "";
                        LogHelper.WriteLine("旧版远程凭据已迁移到管理员加密存储");
                        // 迁移可能把旧版 AES 加密的 ip/pt/address 转为明文，重新读取非敏感项。
                        ReadNonSensitiveSettings(settings);
                    }
                    else if (!ConfigNotice.IsBenignMigrationMessage(migrationMessage))
                    {
                        SecretMigrationFailed = true;
                        SecretMigrationMessage = migrationMessage ?? "";
                        LogHelper.WriteLine("旧版远程凭据未迁移: " + SecretMigrationMessage);
                    }
                }
                catch (Exception ex)
                {
                    SecretMigrationFailed = true;
                    SecretMigrationMessage = "旧版配置迁移异常: " + ex.GetType().Name;
                    LogHelper.WriteLine("旧版远程凭据迁移异常: " + ex.GetType().Name);
                }

                var secrets = LoadRemoteSecrets();
                settings.Username = secrets.ServerUsername ?? "";
                settings.TlsSpkiPinSha256 = secrets.TlsSpkiPinSha256 ?? "";
                settings.HasSavedPassword = !string.IsNullOrEmpty(secrets.ServerPassword);

                HardenConfigFile(OperateIniFile.IniFileName, "配置");
                HardenConfigFile(DevicesPath, "设备");
                settings.AutoStart = AutoStartHelper.IsExists();
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"加载配置失败: {ex.GetType().Name}");
            }

            WanClient.reloadConfig();
            return settings;
        }

        /// <summary>
        /// 仅写入非敏感设置到 INI；机密由 SaveRemoteSecrets 单独写入 SecretStore。
        /// </summary>
        public bool SaveSettings(AppSettings settings)
        {
            try
            {
                OperateIniFile.WriteIniString("setting", "ip", settings.ServerIp ?? "");
                OperateIniFile.WriteIniString("setting", "pt", settings.ServerPort.ToString());
                OperateIniFile.WriteIniString("setting", "protocolmode",
                    RemoteUnlockProtocol.NormalizeModeSetting(settings.RemoteProtocolMode));
                OperateIniFile.WriteIniInt("setting", "remotefallback", settings.AllowRemoteFallback ? 1 : 0);
                OperateIniFile.WriteIniString("setting", "rssi", settings.RssiThreshold.ToString());
                OperateIniFile.WriteIniString("setting", "address", settings.DeviceAddress ?? "");
                OperateIniFile.WriteIniInt("setting", "type", settings.BluetoothType);
                OperateIniFile.WriteIniInt("setting", "autolock", settings.AutoLock ? 1 : 0);
                OperateIniFile.WriteIniInt("setting", "autounlock", settings.AutoUnlock ? 1 : 0);
                OperateIniFile.WriteIniInt("setting", "manuallock", settings.ManualLock ? 1 : 0);
                OperateIniFile.WriteIniInt("setting", "manualunlock", settings.ManualUnlock ? 1 : 0);
                OperateIniFile.WriteIniInt("setting", "lockwhenseen", settings.LockWhenSeen ? 1 : 0);

                // 保存延迟设置
                OperateIniFile.WriteIniInt("setting", "lockdelay", settings.LockDelay);
                OperateIniFile.WriteIniInt("setting", "unlockdelay", settings.UnlockDelay);
                OperateIniFile.WriteIniInt("setting", "actionwarn", settings.ActionWarnSeconds);
                OperateIniFile.WriteIniInt("setting", "lockonlyidle", settings.LockOnlyWhenIdle ? 1 : 0);
                OperateIniFile.WriteIniInt("setting", "idlelock", settings.IdleLockSeconds);
                OperateIniFile.WriteIniInt("setting", "hysteresis", settings.HysteresisDb);
                OperateIniFile.WriteIniInt("setting", "presencetimeout", settings.PresenceTimeout);
                OperateIniFile.WriteIniInt("setting", "requireall", settings.RequireAllDevices ? 1 : 0);
                OperateIniFile.WriteIniInt("setting", "localunlock", settings.UseLocalUnlock ? 1 : 0);
                // 仅高级配置 INI 可控制旧版未认证广播开关；不提供普通 UI 开关。
                OperateIniFile.WriteIniInt("setting", "allowlegacyphonebeacon", settings.AllowLegacyPhoneBeacon ? 1 : 0);
                if (!SaveDevices(settings.Devices))
                {
                    LogHelper.WriteLine("保存配置失败: 设备列表写入失败");
                    return false;
                }

                if (settings.Devices != null && settings.Devices.Count > 0)
                {
                    var first = settings.Devices[0];
                    settings.DeviceAddress = string.IsNullOrEmpty(first.Name)
                        ? first.Address
                        : $"{first.Name}[{first.Address}]";
                    settings.BluetoothType = first.BluetoothType;
                    OperateIniFile.WriteIniString("setting", "address", settings.DeviceAddress ?? "");
                    OperateIniFile.WriteIniInt("setting", "type", settings.BluetoothType);
                }

                HardenConfigFile(OperateIniFile.IniFileName, "配置");
                HardenConfigFile(DevicesPath, "设备");

                if (settings.AutoStart)
                {
                    AutoStartHelper.AddStart();
                }
                else
                {
                    if (AutoStartHelper.IsExists())
                    {
                        AutoStartHelper.RemoveStart();
                    }
                }

                return true;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"保存配置失败: {ex.GetType().Name}");
                return false;
            }
        }

        /// <summary>
        /// 从 SecretStore 读取远程机密；失败时返回 false，调用方可据此拒绝覆盖损坏的机密文件。
        /// </summary>
        public bool TryLoadRemoteSecrets(out RemoteSecrets secrets)
        {
            secrets = null;
            try
            {
                secrets = _secretStore.Load();
                return true;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine("加载远程机密失败: " + ex.GetType().Name);
                return false;
            }
        }

        /// <summary>
        /// 从 SecretStore 读取远程机密；失败时 fail closed 返回空对象并只记录异常类型。
        /// </summary>
        public RemoteSecrets LoadRemoteSecrets()
        {
            RemoteSecrets secrets;
            return TryLoadRemoteSecrets(out secrets) ? secrets : new RemoteSecrets();
        }

        /// <summary>
        /// 将远程用户名/密码/TLS pin 写入 SecretStore；不写 INI，不记录机密内容。
        /// </summary>
        public bool SaveRemoteSecrets(RemoteSecrets secrets)
        {
            if (secrets == null) return false;
            try
            {
                _secretStore.Save(secrets);
                HardenConfigFile(_secretStore.SecretsPath, "机密");
                HardenConfigFile(_secretStore.EntropyPath, "机密");
                return true;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine("保存远程机密失败: " + ex.GetType().Name);
                return false;
            }
        }

        private static void ReadNonSensitiveSettings(AppSettings settings)
        {
            settings.ServerIp = OperateIniFile.ReadIniString("setting", "ip", "127.0.0.1");

            int.TryParse(OperateIniFile.ReadIniString("setting", "pt", "2084"), out int port);
            settings.ServerPort = port > 0 ? port : 2084;

            settings.RemoteProtocolMode = RemoteUnlockProtocol.NormalizeModeSetting(
                OperateIniFile.ReadIniString("setting", "protocolmode", RemoteUnlockProtocol.LegacyModeSetting));
            settings.AllowRemoteFallback = OperateIniFile.ReadIniInt("setting", "remotefallback", 0) == 1;

            int.TryParse(OperateIniFile.ReadIniString("setting", "rssi", "-70"), out int rssi);
            settings.RssiThreshold = rssi;

            settings.DeviceAddress = OperateIniFile.ReadIniString("setting", "address", "");
            settings.BluetoothType = OperateIniFile.ReadIniInt("setting", "type", 1);

            settings.AutoLock = OperateIniFile.ReadIniInt("setting", "autolock", 1) == 1;
            settings.AutoUnlock = OperateIniFile.ReadIniInt("setting", "autounlock", 1) == 1;
            settings.ManualLock = OperateIniFile.ReadIniInt("setting", "manuallock", 1) == 1;
            settings.ManualUnlock = OperateIniFile.ReadIniInt("setting", "manualunlock", 0) == 1;
            settings.LockWhenSeen = OperateIniFile.ReadIniInt("setting", "lockwhenseen", 0) == 1;

            // 读取延迟设置
            settings.LockDelay = OperateIniFile.ReadIniInt("setting", "lockdelay", 15);
            settings.UnlockDelay = OperateIniFile.ReadIniInt("setting", "unlockdelay", 3);
            settings.ActionWarnSeconds = OperateIniFile.ReadIniInt("setting", "actionwarn", 10);
            settings.LockOnlyWhenIdle = OperateIniFile.ReadIniInt("setting", "lockonlyidle", 1) == 1;
            settings.IdleLockSeconds = OperateIniFile.ReadIniInt("setting", "idlelock", 30);
            settings.HysteresisDb = OperateIniFile.ReadIniInt("setting", "hysteresis", 8);
            settings.PresenceTimeout = OperateIniFile.ReadIniInt("setting", "presencetimeout", 8);
            settings.RequireAllDevices = OperateIniFile.ReadIniInt("setting", "requireall", 0) == 1;
            settings.UseLocalUnlock = OperateIniFile.ReadIniInt("setting", "localunlock", 1) == 1;
            settings.AllowLegacyPhoneBeacon = OperateIniFile.ReadIniInt("setting", "allowlegacyphonebeacon", 0) == 1;

            settings.Devices = LoadDevices();
            if (settings.Devices.Count == 0 && !string.IsNullOrWhiteSpace(settings.DeviceAddress))
            {
                settings.Devices.Add(new BoundDevice
                {
                    Name = ExtractName(settings.DeviceAddress),
                    Address = ExtractAddress(settings.DeviceAddress),
                    BluetoothType = settings.BluetoothType,
                    Enabled = true
                });
            }
        }

        /// <summary>
        /// 保存单个非敏感设置（机密不得走此入口）。
        /// </summary>
        public void SaveSetting(string key, string value)
        {
            OperateIniFile.WriteIniString("setting", key, value);
            HardenConfigFile(OperateIniFile.IniFileName, "配置");
        }

        /// <summary>
        /// 保存设备地址
        /// </summary>
        public void SaveDeviceAddress(string address)
        {
            OperateIniFile.WriteIniString("setting", "address", address);
            HardenConfigFile(OperateIniFile.IniFileName, "配置");
        }

        /// <summary>
        /// 保存蓝牙类型
        /// </summary>
        public void SaveBluetoothType(int type)
        {
            OperateIniFile.WriteIniInt("setting", "type", type);
            HardenConfigFile(OperateIniFile.IniFileName, "配置");
        }

        private static string DevicesPath =>
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "devices.json");

        private static List<BoundDevice> LoadDevices()
        {
            try
            {
                if (!File.Exists(DevicesPath))
                    return new List<BoundDevice>();

                var ser = new DataContractJsonSerializer(typeof(List<BoundDevice>));
                using (var fs = File.OpenRead(DevicesPath))
                {
                    return (ser.ReadObject(fs) as List<BoundDevice>) ?? new List<BoundDevice>();
                }
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"加载设备列表失败: {ex.GetType().Name}");
                return new List<BoundDevice>();
            }
        }

        private static bool SaveDevices(List<BoundDevice> devices)
        {
            string error;
            if (!DeviceStore.TrySave(DevicesPath, devices, out error))
            {
                LogHelper.WriteLine("保存设备列表失败: " + error);
                return false;
            }
            HardenConfigFile(DevicesPath, "设备");
            return true;
        }

        /// <summary>
        /// 启动时收紧既有配置/设备/机密/本机凭据/日志文件：仅属主为 SYSTEM/Administrators 的
        /// 普通文件从旧 ACL（如 Users 只读/修改）收紧为管理员独占；不可信文件只记录不授予信任。
        /// </summary>
        public static void HardenStartupFiles()
        {
            var paths = new List<KeyValuePair<string, string>>();
            try { paths.Add(new KeyValuePair<string, string>(OperateIniFile.IniFileName, "配置")); } catch { }
            paths.Add(new KeyValuePair<string, string>(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "devices.json"), "设备"));
            string dataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "UnlockServer");
            paths.Add(new KeyValuePair<string, string>(Path.Combine(dataDir, "secrets.dat"), "机密"));
            paths.Add(new KeyValuePair<string, string>(Path.Combine(dataDir, "secrets.entropy"), "机密"));
            paths.Add(new KeyValuePair<string, string>(Path.Combine(dataDir, "secrets.dat.prev"), "机密"));
            paths.Add(new KeyValuePair<string, string>(Path.Combine(dataDir, "phone-keys.dat"), "手机配对密钥"));
            paths.Add(new KeyValuePair<string, string>(Path.Combine(dataDir, "phone-keys.entropy"), "手机配对密钥"));
            paths.Add(new KeyValuePair<string, string>(Path.Combine(dataDir, "phone-keys.dat.prev"), "手机配对密钥"));
            paths.Add(new KeyValuePair<string, string>(Path.Combine(dataDir, "local.cred"), "本机凭据"));
            paths.Add(new KeyValuePair<string, string>(Path.Combine(dataDir, "cred.entropy"), "本机凭据"));
            paths.Add(new KeyValuePair<string, string>(Path.Combine(dataDir, "provider.log"), "日志"));
            foreach (var item in paths)
                HardenConfigFile(item.Key, item.Value);
        }

        /// <summary>
        /// 收紧已有可信属主文件为管理员独占；旧 DACL（例如 Users 只读/修改）会被替换为
        /// 受保护 AdminFileSddl。不可信属主/重解析点不授予信任，仅记录原因。
        /// </summary>
        private static void HardenConfigFile(string path, string kind)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
                string reason;
                bool alreadyAdminOnly = IpcSecurity.IsTrustedAdminFile(path, out _);
                if (!IpcSecurity.TryTightenLegacyTrustedOwnerFile(path, out reason))
                {
                    LogHelper.WriteLine("跳过收紧不可信" + kind + "文件权限: " + path + " (" + reason + ")");
                    return;
                }
                if (!alreadyAdminOnly)
                    LogHelper.WriteLine("已收紧旧版" + kind + "文件为管理员独占: " + path);
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine("收紧" + kind + "文件权限失败: " + path + " (" + LogRedactor.ForException(ex) + ")");
            }
        }

        private static string ExtractName(string input)
        {
            if (string.IsNullOrEmpty(input)) return "";
            var start = input.LastIndexOf('[');
            return start > 0 ? input.Substring(0, start) : "";
        }

        private static string ExtractAddress(string input)
        {
            return BluetoothDiscover.NormalizeAddress(input) ?? input;
        }
    }
}
