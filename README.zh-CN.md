<div align="center">

<img src="./assets/icon.png" alt="FilePort 图标" width="96" height="96" />

# FilePort

**在 [Paseo](https://paseo.sh) 侧栏中突破工作区目录限制、向 SSH/远端主机拖拽上传文件，并在本机确认打开已挂载映射的文件管理器与终端。**

[English](./README.md) · 简体中文

[![CI](https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml/badge.svg)](https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jjayjackie/FilePort)](https://github.com/jjayjackie/FilePort/releases)
[![Paseo](https://img.shields.io/badge/Paseo-%E2%89%A50.18.1-6e7bff)](https://paseo.sh)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](./LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshots/explorer-zh-dark.png">
  <img alt="FilePort 工业风文件侧栏界面：可点击上级目录面包屑、操作菜单弹窗、属性预览栏与分片上传队列" src="./assets/screenshots/explorer-zh-light.png" width="100%">
</picture>

<sub>界面预览使用合成示例数据。</sub>

</div>

## 核心功能

- ⬆️ **返回上一级目录与多根目录导航**：支持向上按钮、`..` 行、逐段可点击路径面包屑、前进/后退历史以及「工作区根目录 / 主目录 / 已授权根目录 / 最近访问目录」快捷跳转；越出工作区边界时以明确的只读或读写授权提示保护主机安全，并支持随时一键撤销授权。
- 📥 **桌面端直接拖拽上传至 SSH / 远端主机**：直接从桌面拖入文件、嵌套文件夹（完整保留空目录及超过 100 项的目录，精准投递到悬停文件夹或当前目录）或粘贴文件，经由 Paseo 既有插件 RPC 通道直接写入远端主机，无需预先挂载 SSHFS 或二次登录 SSH。默认使用 256 KiB 二进制 `Uint8Array` 分片（自动降级为 192 KiB 规范 Base64），具备增量 SHA-256 校验、原子防覆盖暂存、权限保留替换与不阻塞队列的「跳过 / 保留两者 / 覆盖替换」冲突解决。
- 📤 **异步文件下载与目录打包下载**：通过可取消的后台准备任务（`download.prepare`）准备单文件或 POSIX `ustar` `.tar` 目录归档，在点击手势同步获取浏览器 File System Access 保存句柄（自动回退 32 MiB 浏览器 Blob 上限）。
- 🖥️ **SSH 挂载识别与本机二次确认集成**：通过仅限本机属主可读的独立本地验证文件（`pairing-code-<id>.txt`，客户端会话 HMAC 密钥仅保存在内存中、不落盘浏览器存储）配对本机 Paseo 桌面守护进程，自动发现 **SSHFS / macFUSE / Fuse-T / GVFS SFTP / SMB / NFS / SSHFS-Win** 挂载并持久化维护远端-本机路径映射（支持原地编辑与由本机控制的远端 SSH Shell 类型配置，默认以纯 `ssh -t` 启动，仅在显式标记为 POSIX 后自动切换目录）；在右键菜单中触发 **在本机文件管理器中显示**、**在本机终端中打开** 与 **打开本机 SSH 终端**，跨主机操作一律经本机连接页明确确认后执行，并在启动前针对最终目标路径实时复核生效的挂载条目（Linux 下校验 `/proc/self/mountinfo` 内核挂载 ID，macOS/Windows 下校验实时挂载表与目标文件系统设备身份）、映射修订号与规范映射前缀边界。
- 🐚 **在 Paseo 终端中精确打开目录**：右键任意目录或文件（含递归搜索结果），即可在当前主机对应的工作区直接创建并聚焦到指定工作目录（文件则自动取其父目录）的 Paseo 集成终端。
- 🗂️ **工业风高效文件工作台**：内置 `/` 当前目录过滤、有界可取消可翻页的远端递归文件名搜索、有界文本/十六进制预览与安全转义的 Paseo `<Markdown>` 文件打开链接、新建/重命名/创建副本/剪切复制粘贴、按工作区/授权根隔离的主机回收站（支持指定替代还原目录与二次令牌永久删除）、完整键盘快捷键，以及从 240 pt 窄侧栏到宽屏双栏的自适应布局。
- 🌐 **中英双语与原生主题**：完整支持简体中文与英文，严格遵循 Paseo 浅色/深色主题令牌。

## 工作架构

```mermaid
flowchart LR
  UI["FilePort 面板<br/>（侧栏 / 工作区）"] -- "二进制 / Base64 RPC<br/>（256 KiB / 192 KiB 分片）" --> R["远端 Paseo 主机 (R)<br/>授权根 · 文件 · 传输 · 回收站"]
  UI -- "仅提示确认交接<br/>或定位器至连接页" --> L["本机桌面主机 (L)<br/>本地文件配对 · 挂载表 · 映射规则"]
  L -- "纯 argv execFile / 独立进程启动<br/>（本机确认一次性令牌）" --> OS["访达 / 文件资源管理器<br/>本机终端与 SSH 终端"]
```

## 平台能力矩阵

| 能力 | 桌面端 / Web（本机主机） | 桌面端 / Web（远端 SSH 主机） | 移动端（iOS / Android） |
| --- | --- | --- | --- |
| 上级目录导航与显式根目录授权 | 完整支持 | 完整支持 | 完整支持 |
| 新建 / 重命名 / 复制移动 / 回收站 / 搜索 | 完整支持 | 完整支持 | 完整支持 |
| 在 Paseo 终端中打开指定目录 | 完整支持 | 完整支持 | 完整支持 |
| 桌面拖拽 / 选择器上传与下载 | 完整支持 | 完整支持 | 仅支持浏览与服务端文件管理 |
| 在访达 / 文件资源管理器中显示 | 直接调用（已配对本机） | 交接至已配对本机 L 经确认后执行 | 手动定位器交接 |
| 在本机终端 / SSH 终端中打开 | 直接调用（已配对本机） | 交接至本机 L 经确认后打开映射目录或 `ssh -t` | 手动定位器交接 |

## 安装与配置

需要 Paseo **0.18.1+**，并在 **设置 → 插件 → 启用插件** 中开启插件支持。请在需要浏览文件的每台远端主机以及本机桌面守护进程上分别安装：

```bash
paseo plugin add git:jjayjackie/FilePort
paseo --host <远端主机地址> plugin add git:jjayjackie/FilePort
```

在右侧资源管理器侧栏点击 **`+`** 选择 **FilePort**，或按 <kbd>⌘K</kbd> / <kbd>Ctrl+K</kbd> 执行 **在资源管理器侧栏打开 FilePort**。

如需在远端 SSH 工作区使用 **在本机文件管理器中显示** 与 **在本机终端中打开**：

1. 切换至本机桌面主机，点击侧栏 **FilePort** 打开「连接与挂载」页面并发起本机配对。
2. 在本机桌面打开界面提示的仅属主可读验证文件（`pairing-code-<id>.txt`），输入其中的 6 位一次性配对码完成配对（客户端配对密钥仅保存在当前窗口内存中）。
3. 对自动发现的 SSHFS/SMB/NFS 挂载点击 **绑定映射**（或手动添加如远端 `/srv/projects` → 本机 `/Volumes/build-projects` 的映射），并显式选择目标远端 Paseo 主机。
4. 在 **设置 → FilePort** 中确认 **已配对本机主机 ID**（首次配对时自动填充）。从远端触发本机操作时，请求将转交至本机「连接与挂载」确认卡片，由你在本机核对来源与目标路径后点击执行。

<details>
<summary>通过 Release 归档包离线安装</summary>

```bash
VERSION="0.1.0"
ARCHIVE="file-port-${VERSION}.tar.gz"
BASE_URL="https://github.com/jjayjackie/FilePort/releases/download/v${VERSION}"

curl -fsSLO "${BASE_URL}/SHA256SUMS.txt" &&
  curl -fsSLO "${BASE_URL}/${ARCHIVE}" &&
  grep "  ${ARCHIVE}\$" SHA256SUMS.txt | shasum -a 256 -c - &&
  mkdir -p ~/paseo-plugins &&
  tar -xzf "${ARCHIVE}" -C ~/paseo-plugins &&
  paseo plugin install ~/paseo-plugins/file-port &&
  paseo plugin ls
```

</details>

## 开发与 CI/CD

所有依赖安装、运行时边界与安全审计、资产与多语言校验、客户端/服务端 TypeScript 类型检查、ESLint、跨平台（Ubuntu Node 22/24、macOS、Windows）单元测试与双主机集成测试、Paseo 兼容 CJS 打包与真实运行时求值校验（同时验证 `.tar.gz` 与 `.zip` 发布归档）、阻断式依赖安全审计、CodeQL 代码扫描及归档发布均统一运行于 [GitHub Actions](./.github/workflows/ci.yml) 云端环境，无需在本机安装工具链或本地编译测试。

## 开源许可

[MIT](./LICENSE)。© 2026 jjayjackie.
