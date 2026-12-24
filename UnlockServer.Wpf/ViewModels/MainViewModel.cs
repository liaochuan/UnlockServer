using System;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using UnlockServer.Models;
using UnlockServer.Services;
using UnlockServer.Views;

namespace UnlockServer.ViewModels
{
    public class MainViewModel : ViewModelBase
    {
        private readonly ConfigService _configService;
        private readonly PhoneKeyStore _phoneKeyStore = new PhoneKeyStore();
        private UnlockManager _unlockManager;
        private AppSettings _settings;
        private string _statusText = "就绪";
        private string _currentRssi = "--";
        private bool _isDeviceInRange;
        private bool _isConnected;
        private bool _isMonitoring;
        private int _selectedTab;
        private string _localUnlockStatus = "尚未安装本机解锁组件";
        private readonly DispatcherTimer _autoSaveTimer;
        private volatile int _monitorVersion;
        private bool _suspendAutoSave;
        private bool _credentialSaveFailed;
        private bool _credentialWarningShown;
        private readonly PasswordInputState _passwordState;
        private string _migrationNoticeText = "";
        private bool _showMigrationSuccessNotice;
        private bool _showMigrationFailureDialog;
        private readonly PhoneKeyLoadNoticeState _phoneKeyNoticeState = new PhoneKeyLoadNoticeState();
        private bool _confirmedAutoStart;

        public ObservableCollection<BoundDevice> BoundDevices { get; } = new ObservableCollection<BoundDevice>();

        public string AppVersion { get; } = FormatAppVersion();

        public string WindowTitle => "蓝牙解锁 " + AppVersion;

        private static string FormatAppVersion()
        {
            var version = Assembly.GetExecutingAssembly().GetName().Version;
            return version == null ? "" : "v" + version.ToString(3);
        }

        public AppSettings Settings
        {
            get => _settings;
            set
            {
                if (SetProperty(ref _settings, value))
                    OnPropertyChanged(nameof(RemoteProtocolModeHint));
            }
        }

        public string StatusText
        {
            get => _statusText;
            set => SetProperty(ref _statusText, value);
        }

        public string CurrentRssi
        {
            get => _currentRssi;
            set => SetProperty(ref _currentRssi, value);
        }

        public bool IsDeviceInRange
        {
            get => _isDeviceInRange;
            set => SetProperty(ref _isDeviceInRange, value);
        }

        public bool IsConnected
        {
            get => _isConnected;
            set => SetProperty(ref _isConnected, value);
        }

        public bool IsMonitoring
        {
            get => _isMonitoring;
            set => SetProperty(ref _isMonitoring, value);
        }

        public int SelectedTab
        {
            get => _selectedTab;
            set
            {
                if (SetProperty(ref _selectedTab, value))
                {
                    OnPropertyChanged(nameof(IsTabDevices));
                    OnPropertyChanged(nameof(IsTabUnlock));
                    OnPropertyChanged(nameof(IsTabRules));
                }
            }
        }

        public bool IsTabDevices => SelectedTab == 0;
        public bool IsTabUnlock => SelectedTab == 1;
        public bool IsTabRules => SelectedTab == 2;

        public bool HasNoDevices => BoundDevices.Count == 0;

        public bool HasMultipleDevices => BoundDevices.Count > 1;

        public string InstallButtonText => LocalUnlock.IsProviderRegistered() ? "更新本机解锁" : "启用本机解锁";

        public string SetupHint
        {
            get
            {
                if (BoundDevices.Count == 0)
                    return "下一步：添加手机、手表或鼠标，靠近时解锁，离开时锁屏。";
                if (!IsLocalUnlockReady)
                    return "下一步：到「解锁」页填写 Windows 登录密码（不是 PIN），再点启用。";
                if (!Settings.AutoLock && !Settings.AutoUnlock)
                    return "下一步：到「规则」页打开自动锁屏或自动解锁。";
                return "";
            }
        }

        public bool HasSetupHint => !string.IsNullOrEmpty(SetupHint);

        public string LocalUnlockStatus
        {
            get => _localUnlockStatus;
            set => SetProperty(ref _localUnlockStatus, value);
        }

        public bool IsLocalUnlockReady =>
            !_credentialSaveFailed && LocalUnlock.CanUnlock() &&
            LocalUnlock.HasSavedCredentialFor(Settings != null ? Settings.Username : null);

        public bool HasSavedPassword => _passwordState.HasSavedPassword;

        public string PasswordStatusText => _passwordState.StatusText;

        public string MigrationNoticeText => _migrationNoticeText;

        public bool HasMigrationNotice => !string.IsNullOrEmpty(_migrationNoticeText);

        public string PhoneKeyLoadNoticeText => _phoneKeyNoticeState.NoticeText;

        public bool HasPhoneKeyLoadNotice => !string.IsNullOrEmpty(PhoneKeyLoadNoticeText);

        private bool HasPendingPassword => _passwordState.HasPending;

        public string RemoteProtocolModeHint
        {
            get
            {
                var mode = RemoteUnlockProtocol.ParseMode(Settings != null ? Settings.RemoteProtocolMode : null);
                return mode == RemoteProtocolMode.V2
                    ? "v2：必须校验服务端响应 nonce/ts/ok；仅在服务端已升级支持协议 v2 时使用。"
                    : "legacy（默认）：兼容未升级服务端，仅按本地会话状态判定，不校验响应重放；建议升级服务端后切换 v2。";
            }
        }

        public bool CanUninstallLocalUnlock => LocalUnlock.HasLocalUnlockArtifacts();

        public bool CanTestUnlock => LocalUnlock.IsProviderRegistered() || WanClient.isConfigVal();

        public ICommand SearchDeviceCommand { get; }
        public ICommand LockScreenCommand { get; }
        public ICommand ToggleMonitoringCommand { get; }
        public ICommand ShowWindowCommand { get; }
        public ICommand ExitCommand { get; }
        public ICommand TestServerCommand { get; }
        public ICommand SelectTabCommand { get; }
        public ICommand RemoveDeviceCommand { get; }
        public ICommand InstallLocalUnlockCommand { get; }
        public ICommand UninstallLocalUnlockCommand { get; }
        public ICommand TestUnlockCommand { get; }

        public MainViewModel(AppSettings settings)
        {
            _configService = ConfigService.Instance;
            _settings = settings;
            _confirmedAutoStart = _settings.AutoStart;
            _passwordState = new PasswordInputState(_settings.HasSavedPassword);
            if (_configService.SecretMigrationSucceeded)
            {
                _showMigrationSuccessNotice = true;
            }
            else if (_configService.SecretMigrationFailed)
            {
                _migrationNoticeText = ConfigNotice.BuildMigrationFailureNotice(
                    _configService.SecretMigrationMessage);
                _showMigrationFailureDialog = true;
                OnPropertyChanged(nameof(MigrationNoticeText));
                OnPropertyChanged(nameof(HasMigrationNotice));
            }

            if (string.IsNullOrEmpty(_settings.Username))
                _settings.Username = Environment.UserName;

            foreach (var d in _settings.Devices ?? Enumerable.Empty<BoundDevice>())
            {
                AttachDevice(d);
                BoundDevices.Add(d);
            }

            BoundDevices.CollectionChanged += OnBoundDevicesChanged;

            _autoSaveTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };
            _autoSaveTimer.Tick += (s, e) =>
            {
                _autoSaveTimer.Stop();
                // 普通属性自动保存绝不提交尚未确认的密码输入。
                if (!PersistSettings(false, false))
                    ToastService.Show("配置未完整保存，请检查写入权限后重试。");
            };
            Settings.PropertyChanged += SettingsOnPropertyChanged;

            SearchDeviceCommand = new RelayCommand(SearchDevice);
            LockScreenCommand = new RelayCommand(LockScreen);
            ToggleMonitoringCommand = new RelayCommand(ToggleMonitoring);
            ShowWindowCommand = new RelayCommand(ShowWindow);
            ExitCommand = new RelayCommand(ExitApplication);
            TestServerCommand = new RelayCommand(TestServer);
            SelectTabCommand = new RelayCommand(p =>
            {
                if (p != null && int.TryParse(p.ToString(), out var tab))
                    SelectedTab = tab;
            });
            RemoveDeviceCommand = new RelayCommand(RemoveDevice);
            InstallLocalUnlockCommand = new RelayCommand(InstallLocalUnlock);
            UninstallLocalUnlockCommand = new RelayCommand(UninstallLocalUnlock);
            TestUnlockCommand = new RelayCommand(TestUnlock, _ => CanTestUnlock);

            BluetoothService.Shared.AllowLegacyPhoneBeacon = _settings.AllowLegacyPhoneBeacon;
            BluetoothService.Shared.PhoneNameChanged += OnPhoneNameChanged;
            ReloadPhoneKeysFromStore(false);
            RefreshLocalUnlockStatus();
            InitializeUnlockManager();
        }

        /// <summary>
        /// 重载手机配对密钥并同步一次性/常驻 UI 警告状态；成功重载会清除失败提示，允许后续再次失败重新提示。
        /// </summary>
        private void ReloadPhoneKeysFromStore(bool showNoticeIfPending)
        {
            BluetoothService.Shared.ReloadPhoneKeys();
            bool enteredFailure = _phoneKeyNoticeState.Update(BluetoothService.Shared.PhoneKeyLoadFailed);
            OnPropertyChanged(nameof(PhoneKeyLoadNoticeText));
            OnPropertyChanged(nameof(HasPhoneKeyLoadNotice));
            if (showNoticeIfPending && enteredFailure)
                ShowPendingPhoneKeyNotice();
        }

        private void ShowPendingPhoneKeyNotice()
        {
            string notice = _phoneKeyNoticeState.ConsumeNotice();
            if (!string.IsNullOrEmpty(notice)) MessageDialog.ShowWarning(notice);
        }

        private void SettingsOnPropertyChanged(object sender, PropertyChangedEventArgs e)
        {
            if (_suspendAutoSave) return;
            if (e.PropertyName == nameof(AppSettings.Devices)) return;
            if (e.PropertyName == nameof(AppSettings.RemoteProtocolMode))
                OnPropertyChanged(nameof(RemoteProtocolModeHint));
            if (e.PropertyName == nameof(AppSettings.ServerIp) || e.PropertyName == nameof(AppSettings.ServerPort) ||
                e.PropertyName == nameof(AppSettings.Username) ||
                e.PropertyName == nameof(AppSettings.TlsSpkiPinSha256))
            {
                OnPropertyChanged(nameof(CanTestUnlock));
                CommandManager.InvalidateRequerySuggested();
            }
            if (e.PropertyName == nameof(AppSettings.AutoStart))
            {
                var enabled = Settings.AutoStart;
                Application.Current?.Dispatcher?.BeginInvoke(new Action(() => ApplyAutoStart(enabled)));
                return;
            }
            _autoSaveTimer.Stop();
            _autoSaveTimer.Start();
        }

        private void ApplyAutoStart(bool enabled)
        {
            if (Settings.AutoStart != enabled) return;
            var status = AutoStartHelper.GetStatus();
            if (status != AutoStartStatus.Unknown)
            {
                _confirmedAutoStart = status == AutoStartStatus.Current;
                if (enabled ? _confirmedAutoStart : status == AutoStartStatus.Missing) return;
            }
            if (enabled ? AutoStartHelper.AddStart() : AutoStartHelper.RemoveStart())
            {
                _confirmedAutoStart = enabled;
                return;
            }

            status = AutoStartHelper.GetStatus();
            if (status != AutoStartStatus.Unknown)
                _confirmedAutoStart = status == AutoStartStatus.Current;
            ShowAutoStartState();
            ToastService.Show("开机自启设置失败，请检查 Windows 任务计划程序权限。");
        }

        private void ShowAutoStartState()
        {
            _suspendAutoSave = true;
            try { Settings.AutoStart = _confirmedAutoStart; }
            finally { _suspendAutoSave = false; }
        }

        public void SetPendingPassword(string password)
        {
            if (_passwordState.SetPending(password))
                OnPropertyChanged(nameof(PasswordStatusText));
        }

        /// <summary>
        /// 仅在显式操作（失焦/Enter/安装/测试）时提交密码，不随普通属性自动保存。
        /// </summary>
        public void CommitPendingPassword()
        {
            if (!HasPendingPassword) return;
            PersistSettings(false, true);
        }

        private bool PersistSettings(bool showError = false, bool commitPassword = false, bool saveLocalCredential = true)
        {
            RemoteSecrets stored = null;
            RemoteSecrets secrets = null;
            string savedPassword = null;
            bool passwordProvided = commitPassword && HasPendingPassword;
            try
            {
                _suspendAutoSave = true;
                Settings.Devices = BoundDevices.ToList();

                if (!_configService.TryLoadRemoteSecrets(out stored))
                {
                    LogHelper.WriteLine("保存设置已中止: 无法读取现有远程机密");
                    if (passwordProvided)
                    {
                        _passwordState.MarkSaveFailed();
                        OnPropertyChanged(nameof(PasswordStatusText));
                    }
                    if (showError) MessageDialog.ShowError("无法读取已保存的远程凭据，已停止保存。请管理员检查机密文件。");
                    return false;
                }

                bool shouldSaveSecrets = passwordProvided || _passwordState.HasSavedPassword ||
                    !string.IsNullOrEmpty(Settings.TlsSpkiPinSha256 ?? "") ||
                    !string.IsNullOrEmpty(stored.TlsSpkiPinSha256 ?? "") ||
                    (!string.IsNullOrEmpty(stored.ServerUsername ?? "") &&
                     !string.Equals(stored.ServerUsername, Settings.Username ?? "", StringComparison.Ordinal));
                if (shouldSaveSecrets)
                {
                    secrets = new RemoteSecrets
                    {
                        ServerUsername = Settings.Username ?? "",
                        ServerPassword = passwordProvided ? _passwordState.PendingPassword : (stored.ServerPassword ?? ""),
                        TlsSpkiPinSha256 = Settings.TlsSpkiPinSha256 ?? ""
                    };
                    savedPassword = passwordProvided ? secrets.ServerPassword : null;

                    if (!_configService.SaveRemoteSecrets(secrets))
                    {
                        if (passwordProvided)
                        {
                            _passwordState.MarkSaveFailed();
                            OnPropertyChanged(nameof(PasswordStatusText));
                        }
                        if (showError) MessageDialog.ShowError("保存远程凭据失败");
                        return false;
                    }
                }

                if (!_configService.SaveSettings(Settings))
                {
                    if (showError) MessageDialog.ShowError("配置未完整保存，请检查写入权限后重试。");
                    return false;
                }
                BluetoothService.Shared.AllowLegacyPhoneBeacon = Settings.AllowLegacyPhoneBeacon;
                ReloadPhoneKeysFromStore(showError);

                if (passwordProvided)
                {
                    _passwordState.MarkSaved();
                    OnPropertyChanged(nameof(HasSavedPassword));
                    OnPropertyChanged(nameof(PasswordStatusText));
                }

                WanClient.reloadConfig();
                bool credentialsSaved = true;
                if (saveLocalCredential && savedPassword != null && Settings.UseLocalUnlock &&
                    !string.IsNullOrEmpty(Settings.Username) &&
                    !string.IsNullOrEmpty(savedPassword))
                {
                    credentialsSaved = LocalUnlock.SaveCredential(Settings.Username, savedPassword);
                    _credentialSaveFailed = !credentialsSaved;
                    if (!credentialsSaved)
                    {
                        LogHelper.WriteLine("本机解锁凭据未保存，需要管理员权限或受信任的数据目录");
                        if (!_credentialWarningShown)
                        {
                            _credentialWarningShown = true;
                            ToastService.Show("本机解锁凭据未保存，请以管理员身份重新填写 Windows 密码");
                        }
                        if (showError)
                            MessageDialog.ShowWarning("设置已保存，但本机解锁凭据未能保存，请以管理员身份重新填写 Windows 密码。");
                    }
                    else
                    {
                        _credentialWarningShown = false;
                    }
                }

                ApplySettingsToManager();
                RefreshLocalUnlockStatus();
                if (!credentialsSaved)
                    LocalUnlockStatus = "Windows 密码保存失败，请重试更新本机解锁。";
                RefreshSetupHint();
                return true;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"保存设置失败: {LogRedactor.ForException(ex)}");
                if (showError) MessageDialog.ShowError("保存配置发生错误");
                return false;
            }
            finally
            {
                stored = null;
                secrets = null;
                savedPassword = null;
                _suspendAutoSave = false;
            }
        }

        private void TestServer(object parameter)
        {
            try
            {
                if (!PersistSettings(false, true))
                {
                    MessageDialog.ShowWarning("配置未完整保存，无法用新设置测试连接。");
                    return;
                }
                WanClient.reloadConfig();
                if (WanClient.TestServer(out var message))
                    MessageDialog.ShowSuccess(message);
                else
                    MessageDialog.ShowWarning(message);
            }
            catch (Exception ex)
            {
                MessageDialog.ShowError("测试连接失败: " + ex.GetType().Name);
            }
        }

        private void InstallLocalUnlock(object parameter)
        {
            try
            {
                if (string.IsNullOrEmpty(Settings.Username) || (!HasPendingPassword && !_passwordState.HasSavedPassword))
                {
                    MessageDialog.ShowWarning("请先填写 Windows 用户名和密码，再安装本机解锁。");
                    return;
                }

                if (!PersistSettings(false, true))
                {
                    MessageDialog.ShowError("保存配置失败，未安装本机解锁。");
                    return;
                }

                RemoteSecrets remoteSecrets;
                string secretPassword = _configService.TryLoadRemoteSecrets(out remoteSecrets)
                    ? (remoteSecrets.ServerPassword ?? "")
                    : "";
                remoteSecrets = null;
                if (string.IsNullOrEmpty(secretPassword))
                {
                    MessageDialog.ShowWarning("未找到已保存的 Windows 密码，请重新填写后再安装本机解锁。");
                    return;
                }

                var alreadyInstalled = LocalUnlock.IsProviderRegistered();
                var needsInstall = !alreadyInstalled || LocalUnlock.IsProviderUpdateAvailable();
                var enableLocalUnlock = !alreadyInstalled || !LocalUnlock.HasSavedCredential();
                if (needsInstall)
                {
                    var confirmation = alreadyInstalled
                        ? "发现不同版本的锁屏组件，需要管理员权限更新。更新后请重启 Windows。是否继续？"
                        : "将安装本机解锁组件，锁屏后可由本机直接解锁。是否继续？";
                    if (!MessageDialog.ShowConfirm(confirmation))
                        return;

                    if (!LocalUnlock.RelaunchElevatedToInstall())
                    {
                        RefreshLocalUnlockStatus();
                        MessageDialog.ShowWarning("组件安装或更新未完成。请检查管理员授权和锁屏组件是否被占用。");
                        return;
                    }
                }

                var saved = LocalUnlock.SaveCredential(Settings.Username, secretPassword);
                secretPassword = null;
                _credentialSaveFailed = !saved;

                if (enableLocalUnlock)
                    Settings.UseLocalUnlock = true;
                _autoSaveTimer.Stop();
                if (!PersistSettings(false, false, false))
                {
                    RefreshLocalUnlockStatus();
                    MessageDialog.ShowWarning("本机解锁凭据已保存，但应用配置未完整保存。请检查写入权限后重试。");
                    return;
                }
                RefreshLocalUnlockStatus();
                if (!saved)
                {
                    MessageDialog.ShowWarning("保存本机解锁凭据失败。请以管理员身份重新运行本程序并填写 Windows 密码。");
                    return;
                }
                if (needsInstall && alreadyInstalled)
                    MessageDialog.ShowSuccess("本机解锁组件和密码已更新。请重启 Windows 以加载新组件。");
                else if (enableLocalUnlock)
                    MessageDialog.ShowSuccess("本机解锁已启用。之后靠近绑定设备即可自动解锁，无需远程服务。");
                else
                    MessageDialog.ShowSuccess("本机解锁凭据已更新。");
            }
            catch (Exception ex)
            {
                MessageDialog.ShowError("安装失败: " + ex.Message);
            }
        }

        private bool SaveLocalCredential()
        {
            RemoteSecrets remoteSecrets;
            string password = _configService.TryLoadRemoteSecrets(out remoteSecrets)
                ? (remoteSecrets.ServerPassword ?? "")
                : "";
            remoteSecrets = null;
            if (!string.IsNullOrEmpty(password) &&
                LocalUnlock.SaveCredential(Settings.Username, password))
            {
                password = null;
                _credentialSaveFailed = false;
                return true;
            }
            password = null;
            _credentialSaveFailed = true;
            RefreshLocalUnlockStatus();
            LocalUnlockStatus = "Windows 密码保存失败，请重试更新本机解锁。";
            MessageDialog.ShowError(LocalUnlockStatus);
            return false;
        }

        private void UninstallLocalUnlock(object parameter)
        {
            try
            {
                if (!CanUninstallLocalUnlock)
                {
                    MessageDialog.ShowWarning("尚未安装本机解锁组件。");
                    return;
                }

                if (!MessageDialog.ShowConfirm("将卸载锁屏解锁组件，并删除本机锁屏组件保存的凭据。锁屏后需用密码或 PIN 登录。是否继续？"))
                    return;

                if (!LocalUnlock.RelaunchElevatedToUninstall())
                {
                    RefreshLocalUnlockStatus();
                    MessageDialog.ShowWarning("卸载未完成。请检查管理员授权，或重启 Windows 后再试。");
                    return;
                }

                Settings.UseLocalUnlock = false;
                _credentialSaveFailed = false;
                _autoSaveTimer.Stop();
                if (!PersistSettings(false, false, false))
                {
                    RefreshLocalUnlockStatus();
                    MessageDialog.ShowWarning("组件已卸载，但应用配置未完整保存。请检查写入权限。");
                    return;
                }
                RefreshLocalUnlockStatus();
                MessageDialog.ShowSuccess("本机解锁已卸载。锁屏图标会在下次锁屏后消失。");
            }
            catch (Exception ex)
            {
                MessageDialog.ShowError("卸载失败: " + ex.Message);
            }
        }

        private void TestUnlock(object parameter)
        {
            try
            {
                if (!MessageDialog.ShowConfirm("将会锁屏，然后约 5 秒后自动解锁。若解锁失败，请用密码或 PIN 手动登录。是否继续？"))
                    return;

                if (!string.IsNullOrEmpty(Settings.Username) && (HasPendingPassword || _passwordState.HasSavedPassword))
                {
                    if (!PersistSettings(false, true, false))
                    {
                        MessageDialog.ShowWarning("配置未完整保存，已停止解锁测试。");
                        return;
                    }
                    if (LocalUnlock.IsProviderRegistered())
                    {
                        RemoteSecrets remoteSecrets;
                        string secretPassword = _configService.TryLoadRemoteSecrets(out remoteSecrets)
                            ? (remoteSecrets.ServerPassword ?? "")
                            : "";
                        remoteSecrets = null;
                        if (string.IsNullOrEmpty(secretPassword) ||
                            !LocalUnlock.SaveCredential(Settings.Username, secretPassword))
                        {
                            secretPassword = null;
                            _credentialSaveFailed = true;
                            LogHelper.WriteLine("解锁测试前保存本机解锁凭据失败，继续使用现有凭据");
                            if (!LocalUnlock.HasSavedCredentialFor(Settings.Username))
                            {
                                RefreshLocalUnlockStatus();
                                MessageDialog.ShowWarning("本机解锁凭据未能保存，请以管理员身份重新填写 Windows 密码后再测试。");
                                return;
                            }
                        }
                        else
                        {
                            secretPassword = null;
                            _credentialSaveFailed = false;
                        }
                    }
                    RefreshLocalUnlockStatus();
                }

                if (_unlockManager == null)
                    InitializeUnlockManager();

                _unlockManager.UnlockTestFinished = OnUnlockTestFinished;
                if (!_unlockManager.BeginUnlockTest(5, out var error))
                {
                    MessageDialog.ShowWarning(error);
                    return;
                }

                StatusText = "解锁测试中";
            }
            catch (Exception ex)
            {
                MessageDialog.ShowError("无法开始解锁测试: " + ex.Message);
            }
        }

        private void OnUnlockTestFinished(bool ok)
        {
            if (IsMonitoring)
                StatusText = "监控中";
            else
                StatusText = WanClient.QueryCurrentSessionLocked() == true ? "已锁定" : "就绪";
            if (!ok)
                ToastService.Show("解锁测试未通过，请检查 Windows 锁屏和解锁组件状态。");
        }

        private void SearchDevice(object parameter)
        {
            OnRequestSearchDevice?.Invoke(this, 0);
        }

        private void OnBoundDevicesChanged(object sender, NotifyCollectionChangedEventArgs e)
        {
            if (e.NewItems != null)
            {
                foreach (BoundDevice d in e.NewItems)
                    AttachDevice(d);
            }
            if (e.OldItems != null)
            {
                foreach (BoundDevice d in e.OldItems)
                    DetachDevice(d);
            }
            OnPropertyChanged(nameof(HasNoDevices));
            RefreshSetupHint();
        }

        private void AttachDevice(BoundDevice device)
        {
            if (device == null) return;
            device.PropertyChanged -= BoundDeviceOnPropertyChanged;
            device.PropertyChanged += BoundDeviceOnPropertyChanged;
        }

        private void DetachDevice(BoundDevice device)
        {
            if (device == null) return;
            device.PropertyChanged -= BoundDeviceOnPropertyChanged;
        }

        private void BoundDeviceOnPropertyChanged(object sender, PropertyChangedEventArgs e)
        {
            if (e.PropertyName != nameof(BoundDevice.Enabled) &&
                e.PropertyName != nameof(BoundDevice.MaintainConnection)) return;
            SaveBoundDevices(false);
        }

        private void RemoveDevice(object parameter)
        {
            var device = parameter as BoundDevice;
            if (device == null) return;
            bool isPhone = BoundDevice.IsPhoneLogicalAddress(device.Address);
            string confirm = "移除设备「" + device.DisplayName + "」？" +
                (isPhone ? "将同时删除已保存的手机配对密钥，之后该手机无法再通过认证广播解锁。" : "");
            if (!MessageDialog.ShowConfirm(confirm)) return;

            if (isPhone)
            {
                string keyId = BoundDevice.GetPhoneKeyId(device.Address);
                try
                {
                    if (!string.IsNullOrEmpty(keyId))
                        _phoneKeyStore.Remove(keyId);
                }
                catch (Exception ex)
                {
                    LogHelper.WriteLine("移除手机配对密钥失败: " + ex.GetType().Name);
                    MessageDialog.ShowWarning("移除设备失败：无法更新手机配对密钥库，请管理员检查后重试。");
                    return;
                }
                finally
                {
                    ReloadPhoneKeysFromStore(false);
                }
            }

            BoundDevices.Remove(device);
            SaveBoundDevices(false);
        }

        private bool SaveBoundDevices(bool refreshBluetooth)
        {
            Settings.Devices = BoundDevices.ToList();
            var saved = _configService.SaveSettings(Settings);
            SyncBoundDevicesToManager(refreshBluetooth);
            if (!saved)
                ToastService.Show("设备设置未完整保存，请检查写入权限后重试。");
            return saved;
        }

        public void AddBoundDevice(string address, int bluetoothType)
        {
            // 设备列表可能返回 "名称[phone:<KeyId>]"：逻辑地址保持原样，不做 MAC 规范化。
            string rawAddress = address ?? "";
            var bracketStart = rawAddress.LastIndexOf('[');
            var bracketEnd = rawAddress.LastIndexOf(']');
            string inner = bracketStart >= 0 && bracketEnd > bracketStart
                ? rawAddress.Substring(bracketStart + 1, bracketEnd - bracketStart - 1)
                : rawAddress;
            var mac = BoundDevice.IsPhoneLogicalAddress(inner)
                ? inner.Trim()
                : BluetoothDiscover.NormalizeAddress(address);
            if (string.IsNullOrEmpty(mac)) return;

            var name = address ?? "";
            var start = name.LastIndexOf('[');
            if (start > 0) name = name.Substring(0, start);

            var existing = BoundDevices.FirstOrDefault(d =>
                mac.Equals(d.NormalizedAddress, StringComparison.OrdinalIgnoreCase));
            if (existing != null)
            {
                existing.Name = name;
                existing.BluetoothType = bluetoothType;
                existing.Enabled = true;
            }
            else
            {
                BoundDevices.Add(new BoundDevice
                {
                    Name = name,
                    Address = mac,
                    BluetoothType = bluetoothType,
                    Enabled = true
                });
            }

            var saved = SaveBoundDevices(true);
            if (!IsMonitoring)
                StartMonitoring();
            RefreshSetupHint();
            if (!saved) return;

            if (!LocalUnlock.CanUnlock())
                ToastService.Show("已添加设备。请到「解锁」页填写 Windows 密码并启用本机解锁。");
            else if (!Settings.AutoLock && !Settings.AutoUnlock)
                ToastService.Show("已添加设备。可到「规则」页打开自动锁屏/解锁。");
            else
                ToastService.Show("已添加设备，正在监控。");
        }

        /// <summary>
        /// 配对成功后新增或更新逻辑地址 phone:&lt;KeyId&gt; 的绑定设备，不显示密钥，保持连接始终关闭。
        /// </summary>
        public void AddOrUpdatePhoneDevice(BoundDevice paired)
        {
            if (paired == null || !BoundDevice.IsPhoneLogicalAddress(paired.Address))
                throw new ArgumentException("手机配对设备地址必须为 phone:<KeyId>", nameof(paired));
            string address = paired.Address.Trim();
            string name = (paired.Name ?? "").Trim();
            var existing = BoundDevices.FirstOrDefault(d =>
                string.Equals(d.NormalizedAddress, address, StringComparison.OrdinalIgnoreCase));
            BoundDevice added = null;
            string originalName = null;
            int originalType = 0;
            bool originalEnabled = false;
            bool originalMaintained = false;
            if (existing != null)
            {
                originalName = existing.Name;
                originalType = existing.BluetoothType;
                originalEnabled = existing.Enabled;
                originalMaintained = existing.MaintainConnection;
                existing.Name = name;
                existing.BluetoothType = 2;
                existing.Enabled = true;
                existing.MaintainConnection = false;
            }
            else
            {
                added = new BoundDevice
                {
                    Name = name,
                    Address = address,
                    BluetoothType = 2,
                    Enabled = true,
                    MaintainConnection = false
                };
                BoundDevices.Add(added);
            }

            Settings.Devices = BoundDevices.ToList();
            if (!_configService.SaveSettings(Settings))
            {
                // 设备持久化失败时撤销本次内存变更，避免与已回滚的密钥形成孤立设备。
                if (added != null)
                    BoundDevices.Remove(added);
                else if (existing != null)
                {
                    existing.Name = originalName;
                    existing.BluetoothType = originalType;
                    existing.Enabled = originalEnabled;
                    existing.MaintainConnection = originalMaintained;
                }
                Settings.Devices = BoundDevices.ToList();
                throw new InvalidOperationException("保存设备列表失败");
            }
            BluetoothService.Shared.AllowLegacyPhoneBeacon = Settings.AllowLegacyPhoneBeacon;
            ReloadPhoneKeysFromStore(false);
            SyncBoundDevicesToManager(false);
            if (!IsMonitoring) StartMonitoring();
            RefreshSetupHint();
        }

        private void LockScreen(object parameter)
        {
            try
            {
                if (_unlockManager?.sessionSwitchClass != null)
                {
                    _unlockManager.sessionSwitchClass.MarkSoftwareLockIssued();
                }
                if (!WanClient.LockPc())
                {
                    _unlockManager?.sessionSwitchClass?.ClearSoftwareLockIssued();
                    MessageDialog.ShowWarning("Windows 未接受锁屏请求，请重试。");
                    return;
                }
                _unlockManager?.MarkSoftwareLock();
                StatusText = "已锁定";
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"锁屏失败: {LogRedactor.ForException(ex)}");
            }
        }

        private void ToggleMonitoring(object parameter)
        {
            if (IsMonitoring)
            {
                StopMonitoring();
                return;
            }

            if (BoundDevices.Count == 0)
            {
                SelectedTab = 0;
                MessageDialog.ShowWarning("请先添加一台蓝牙设备，再开始监控。");
                return;
            }

            StartMonitoring();
        }

        private void ShowWindow(object parameter) => OnRequestShowWindow?.Invoke(this, EventArgs.Empty);

        private void ExitApplication(object parameter)
        {
            if (MessageDialog.ShowConfirm("是否退出程序？"))
                OnRequestExit?.Invoke(this, EventArgs.Empty);
        }

        public void Initialize()
        {
            if (_showMigrationSuccessNotice)
            {
                _showMigrationSuccessNotice = false;
                MessageDialog.ShowSuccess(ConfigNotice.BuildMigrationSuccessNotice(
                    _configService.SecretMigrationMessage));
            }
            if (_showMigrationFailureDialog)
            {
                _showMigrationFailureDialog = false;
                MessageDialog.ShowWarning(MigrationNoticeText);
            }
            ShowPendingPhoneKeyNotice();
            if (AutoStartHelper.GetStatus() == AutoStartStatus.Outdated)
            {
                _confirmedAutoStart = AutoStartHelper.AddStart();
                ShowAutoStartState();
                if (!_confirmedAutoStart)
                    ToastService.Show("开机自启仍指向旧位置。请以管理员身份重新开启开机自启。");
            }

            if (BoundDevices.Count > 0)
                StartMonitoring();
            else
            {
                StatusText = "待设置";
                CurrentRssi = "请先添加设备";
                IsDeviceInRange = false;
            }
            RefreshSetupHint();
        }

        public Task CleanupAsync()
        {
            BluetoothService.Shared.PhoneNameChanged -= OnPhoneNameChanged;
            _autoSaveTimer.Stop();
            _monitorVersion++;
            IsMonitoring = false;
            IsConnected = false;
            StatusText = "正在退出";
            return _unlockManager?.StopAndDrainAsync() ?? Task.CompletedTask;
        }

        private void OnPhoneNameChanged(string address, string name)
        {
            if (string.IsNullOrWhiteSpace(address) || string.IsNullOrWhiteSpace(name)) return;
            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher == null) return;
            dispatcher.BeginInvoke(new Action(() => ApplyPhoneNameFromBroadcast(address, name)));
        }

        private void ApplyPhoneNameFromBroadcast(string address, string name)
        {
            var device = BoundDevices.FirstOrDefault(d =>
                d.IsPhoneBeacon &&
                string.Equals(d.NormalizedAddress, address, StringComparison.OrdinalIgnoreCase));
            if (device == null) return;
            string normalized = UnlockPhoneBeacon.NormalizeDeviceName(name);
            if (string.Equals(device.Name, normalized, StringComparison.Ordinal)) return;
            device.Name = normalized;
            Settings.Devices = BoundDevices.ToList();
            if (!_configService.SaveSettings(Settings))
                LogHelper.WriteLine("保存手机设备名称失败");
        }

        private void InitializeUnlockManager()
        {
            try
            {
                _unlockManager = new UnlockManager
                {
                    rssiyuzhi = Settings.RssiThreshold,
                    hysteresisDb = Settings.HysteresisDb,
                    presenceTimeout = Settings.PresenceTimeout,
                    isautolock = Settings.AutoLock,
                    isautounlock = Settings.AutoUnlock,
                    manuallock = Settings.ManualLock,
                    manualunlock = Settings.ManualUnlock,
                    lockWhenSeen = Settings.LockWhenSeen,
                    lockDelay = Settings.LockDelay,
                    unlockDelay = Settings.UnlockDelay,
                    actionWarnSeconds = Settings.ActionWarnSeconds,
                    lockOnlyWhenIdle = Settings.LockOnlyWhenIdle,
                    idleLockSeconds = Settings.IdleLockSeconds,
                    requireAllDevices = Settings.RequireAllDevices,
                    useLocalUnlock = Settings.UseLocalUnlock,
                    allowRemoteFallback = Settings.AllowRemoteFallback
                };
                _unlockManager.SetBoundDevices(BoundDevices);
                _unlockManager.UpdategRssi = UpdateRssiDisplay;
                _unlockManager.UpdateDevicePresence = UpdateDevicePresence;
                _unlockManager.UnlockTestFinished = OnUnlockTestFinished;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"初始化解锁管理器失败: {LogRedactor.ForException(ex)}");
            }
        }

        private void StartMonitoring()
        {
            _monitorVersion++;
            try
            {
                if (_unlockManager == null)
                    InitializeUnlockManager();
                SyncBoundDevicesToManager(false);
                _unlockManager?.Start();
                IsMonitoring = true;
                StatusText = "监控中";
                IsConnected = true;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"启动监控失败: {LogRedactor.ForException(ex)}");
                MessageDialog.ShowError("启动蓝牙监控失败，可能没有蓝牙硬件或者不兼容！");
            }
        }

        private void StopMonitoring()
        {
            _monitorVersion++;
            try
            {
                _unlockManager?.Stop();
                IsMonitoring = false;
                StatusText = "已停止";
                IsConnected = false;
                CurrentRssi = "--";
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"停止监控失败: {LogRedactor.ForException(ex)}");
            }
        }

        private void SyncBoundDevicesToManager(bool restartIfNeeded)
        {
            if (_unlockManager == null) return;
            var oldType = _unlockManager.bletype;
            _unlockManager.SetBoundDevices(BoundDevices);
            if (!IsMonitoring) return;
            if (restartIfNeeded || _unlockManager.bletype != oldType)
            {
                _monitorVersion++;
                _unlockManager.Stop();
                _unlockManager.Start();
            }
        }

        private void UpdateRssiDisplay(string displayText, bool inRange)
        {
            var version = _monitorVersion;
            Application.Current?.Dispatcher?.BeginInvoke(new Action(() =>
            {
                if (!IsMonitoring || version != _monitorVersion) return;
                CurrentRssi = displayText;
                IsDeviceInRange = inRange;
            }));
        }

        private void UpdateDevicePresence(string address, short rssi, bool inRange, string status)
        {
            var version = _monitorVersion;
            Application.Current?.Dispatcher?.BeginInvoke(new Action(() =>
            {
                if (!IsMonitoring || version != _monitorVersion) return;
                var device = BoundDevices.FirstOrDefault(d =>
                    address.Equals(d.NormalizedAddress, StringComparison.OrdinalIgnoreCase));
                if (device == null) return;
                device.Rssi = rssi;
                device.IsInRange = inRange;
                device.StatusText = status;
            }));
        }

        private void ApplySettingsToManager()
        {
            BluetoothService.Shared.AllowLegacyPhoneBeacon = Settings.AllowLegacyPhoneBeacon;
            ReloadPhoneKeysFromStore(false);
            if (_unlockManager == null) return;
            _unlockManager.ApplyRuntimeSettings(
                Settings.RssiThreshold,
                Settings.HysteresisDb,
                Settings.PresenceTimeout,
                Settings.LockDelay,
                Settings.UnlockDelay,
                Settings.ActionWarnSeconds,
                Settings.AutoLock,
                Settings.AutoUnlock,
                Settings.ManualLock,
                Settings.ManualUnlock,
                Settings.RequireAllDevices,
                Settings.UseLocalUnlock,
                Settings.LockOnlyWhenIdle,
                Settings.IdleLockSeconds,
                Settings.LockWhenSeen,
                Settings.AllowRemoteFallback);
            SyncBoundDevicesToManager(false);
        }

        private void RefreshLocalUnlockStatus()
        {
            if (LocalUnlock.IsAdministrator()) LocalUnlock.MigrateLegacyCredentialIfNeeded();
            LocalUnlockStatus = _credentialSaveFailed
                ? "本机解锁凭据未保存，请以管理员身份重新填写 Windows 密码"
                : LocalUnlock.StatusText(Settings != null ? Settings.Username : null);
            OnPropertyChanged(nameof(IsLocalUnlockReady));
            OnPropertyChanged(nameof(CanUninstallLocalUnlock));
            OnPropertyChanged(nameof(CanTestUnlock));
            OnPropertyChanged(nameof(InstallButtonText));
            (TestUnlockCommand as RelayCommand)?.RaiseCanExecuteChanged();
            RefreshSetupHint();
        }

        private void RefreshSetupHint()
        {
            OnPropertyChanged(nameof(SetupHint));
            OnPropertyChanged(nameof(HasSetupHint));
            OnPropertyChanged(nameof(HasMultipleDevices));
        }

        public event EventHandler<int> OnRequestSearchDevice;
        public event EventHandler OnRequestShowWindow;
        public event EventHandler OnRequestExit;
    }
}
