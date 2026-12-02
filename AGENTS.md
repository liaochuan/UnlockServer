# AGENTS.md

本仓库是 [zixing131/UnlockServer](https://github.com/zixing131/UnlockServer) 的个人 fork（`origin` 指向 `liaochuan/UnlockServer`）。项目主体是 .NET Framework 4.8 WPF 应用，另含原生 C++ 凭据提供程序和旧版 WinForms 程序。

## 个人 fork 开发约定

### 分支规则

- `main` 只读：仅用于同步 upstream（`zixing131/UnlockServer`）和发起 PR。
- 个人改动一律提交到个人分支 `liaocl`。
- 不向 `upstream` 推送；个人分支默认也不推送，除非明确需要。
- 个人分支从 `main` 创建，不在其他分支上派生。

### 构建与打包

- 解决方案：`UnlockServer.sln`。
- 主程序：`UnlockServer.Wpf`（.NET Framework 4.8，WinExe，AnyCPU）；旧版 WinForms 程序在 `UnlockServer`；原生 x64 凭据提供程序在 `UnlockServer.Provider`。
- 构建脚本：`scripts/build-wpf.ps1`
  - `-Configuration Debug|Release`，默认 `Release`。
  - `-WithProvider`：额外构建原生 x64 凭据提供程序，需要 Visual Studio v143 C++ 工具链。
  - 自动从 NuGet 还原 `InTheHand.Net.Bluetooth 4.0.30` 到 `packages/`。
  - MSBuild 查找顺序：`PATH` 中的 `MSBuild.exe` → `vswhere` 找到的 Visual Studio MSBuild → `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe` 配合 `NETFX 4.8 Tools` 和 `Microsoft.Net.Compilers.Toolset 4.12.0`。
  - 产物：`UnlockServer.Wpf\bin\<Configuration>\UnlockServer.exe`。
  - 示例：`powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release`。
- 测试脚本：
  - `scripts/test-provider-protocol.ps1`：需要 Visual Studio v143，编译并运行 `tests/UnlockServer.Provider.Tests`。
  - `scripts/test-windows-service.ps1 -Configuration <Debug|Release>`：依赖已构建的 WPF 输出。
- 仓库没有安装包/发布脚本（MSIX、Inno Setup 等），也没有签名配置。
- 本机（2026-12-02）环境缺失：未安装 .NET SDK（仅有 6.0 / 8.0 运行时）、Visual Studio / `vswhere`、.NET Framework 4.8 targeting pack、`NETFX 4.8 Tools`。现有脚本无法在本机完成构建，**构建未验证**。
- 补齐方式：安装 Visual Studio Build Tools（.NET 桌面生成工具 + .NET Framework 4.8 targeting pack）；需要构建 Provider 时再勾选「使用 C++ 的桌面开发」（v143）。安装后运行上面的示例命令验证。

### README 维护

- 新增、修改或删除对上游可感知的行为（功能、构建方式、文档结构、默认行为）时，在**同一个提交**里更新 README 顶部的「相较上游的修改点」清单。
- 清单只写对上游可感知的变化，不写分支创建、命令执行等过程。
- 修改点被上游吸收后，从清单中删除，不留过时描述。
- 构建 / 测试结论必须来自实际执行；未执行的项标注「未验证」。

### 敏感数据

- 禁止入库：`unlockserver.ini`（含 AES 加密的账号密码、服务器地址、设备 MAC）、`*.log`、`bin/`、`obj/`、`packages/`、签名证书与私钥（`*.pfx`、`*.snk`、`*.pem`、`*.key`）、真实账号密码 / token。
- 提交前自查：

  ```powershell
  git status --short
  git diff --cached
  Select-String -Path <改动文件> -Pattern 'ghp_|github_pat_|sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY|(password|secret|token|api[_-]?key)\s*[:=]'
  ```

- 发现密钥或真实凭据：移除并改为占位符，同时轮换已泄露的凭据。

### 同步上游

```bash
git fetch upstream
git switch main
git merge --ff-only upstream/main
git switch liaocl
git merge main
```

同步后重新构建 / 验证，并修正 README 修改点清单。
