# CloudDesk 实例 Agent（C++17 骨架）

> **本机无 C++ 工具链，本目录未做编译验证。** 仅作为接口契约与实现骨架归档，供具备
> Windows / Linux C++ 工具链的环境接管。

## 目录

```
native/agent/
├── CMakeLists.txt                   # 双平台构建契约（Windows 服务 / Linux systemd）
├── README.md
├── include/
│   ├── screen_capture.h             # 采集抽象（DXGI / X11 SHM / PipeWire）
│   └── input_inject.h               # 注入抽象（SendInput / XTest / uinput），含只读开关
├── src/
│   └── agent_service_win.cpp        # 服务入口骨架（Windows SCM / POSIX 主循环共用核心）
└── systemd/
    └── clouddesk-agent.service      # Linux 无头会话部署示例
```

## 接口契约（对齐 Go 实现）

| C++ | Go（本项目） | 说明 |
|---|---|---|
| `ScreenCaptureFrame` | `engine.Nv12Frame` | 宽高为偶数，Y=w*h，UV=w*h/2 交织 |
| `ScreenCapturer::RequestKeyFrame` | `MediaSession.RequestKeyframe` | 截图前请求关键帧（FR-07） |
| `InputInjector::SendKey/SendMouse*` | `proto.KeyAction` / `proto.MouseMove` / `MouseAction` / `MouseWheel` | 键码与修饰键位集一致 |
| `InputInjector::SetReadOnly` | `proto.ReadonlyToggle` | 只读模式（FR-09） |
| 电源通知 | `proto.PowerStateNotify` | 开/关机状态上报（管理平面带外指令） |

## 部署说明

- **Windows**：服务形态，自动启动（`sc create clouddesk-agent binPath= ... start= auto`）；
  登录界面（WinSta0）注入需 LocalSystem 或 UI0Detect 授权，属 FR-23 专项。
- **Linux**：`systemd/clouddesk-agent.service` 为示例单元；无头会话需 Xvfb/Wayland headless
  合成器，注入需 `input` 组或 uinput udev 规则；日志走 journald。
- 实例 ID / 连接密码持久化在系统凭据库（Windows DPAPI、Linux root-only key file），
  **不写命令行、不进仓库**。

## 未实现范围（骨架阶段）

- 真实采集与注入实现（仅头文件契约 + 服务骨架）；
- WSS 会话循环、协议编解码、文件传输接收端（Go 侧已实现，C++ 侧留待引擎批次）；
- Windows SCM 状态机与 Linux 信号处理的具体实现；
- 构建前置：C++17 编译器 + CMake ≥ 3.20 + minirtc SDK（`-DMINIRTC_ROOT=...`，
  LGPL 链接形态以法务 G0 结论为准）。
