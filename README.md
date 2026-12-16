# Disasm

基于 Zydis 4.0 的轻量 PE 反编译器。项目从零实现 PE 解析、函数发现、控制流结构化与伪 C 输出，除仓库内自带的 `Zydis.h` / `Zydis.c` 外没有其他第三方依赖。

生成的 C 文件会嵌入原始 PE 文件，并在运行时映射原始映像、应用重定位与导入表，再由 `main()` 调用还原入口。当前仍是实验性伪 C 反编译，**不能保证**与原程序逐位行为一致。

## 用法

```text
decompiler.exe -help
decompiler.exe -f <in> -c <out>
```

示例：

```bat
Disasm\build\Release\decompiler.exe -f C:\Windows\System32\ping.exe -c ping.c
```

只支持以上参数；其他参数会被拒绝。

## 编译

使用 Visual Studio 18 自带 CMake：

```bat
cmake -S Disasm -B build -G "Visual Studio 18 2026" -A x64
cmake --build build --config Release
```

生成物：

```text
Disasm\build\Release\decompiler.exe
```

也可以直接打开 `Disasm\ConsoleApplication1.slnx` 用 Visual Studio 编译。需要启用“使用 C++ 的桌面开发”工作负载。

## 代码签名

每次构建后都会自动调用 `signtool` 对生成的 EXE 签名，避免未签名 PE 被 CFG / Defender 拦截。

当前证书：

- 名称：`CN=Disasm Signing Root`
- SHA1：`BED824D8883639BA33C8E61907D2F50E63E9DA53`
- 公钥证书：`Disasm/DisasmSigningRoot.cer`

签名配置在：

- `Disasm/CMakeLists.txt` 的 `POST_BUILD`
- `Disasm/ConsoleApplication1.vcxproj` 四个配置的 `PostBuildEvent`

构建机上需要把带私钥的同名证书安装到 `CurrentUser\My`，否则 `signtool` 会找不到证书。

## 输出特点

- 原始 PE 文件以字节数组嵌入生成 C。
- `map_original_pe()` 在运行时分配原始 `ImageBase`（冲突时选择备用基址）、复制 PE 头和节区、应用重定位并解析导入表。
- `RDn(a)` 通过 `pe_ptr()` 按原始 VA 访问映射映像；`LEA` 使用 `PE_ADDR(...)` 取得真实地址。
- 外部 API 保留原始 C 调用形式，例如 `GetAddrInfoW(...)`；通过 `init_apis()` 动态绑定真实函数。
- 函数发现覆盖：PE 入口、导出表（EAT）函数、直接 `call` 目标，以及 x64 `.pdata` 异常表/运行时函数表；去重后默认输出全部已发现函数，不再只限于入口可达闭包。导出函数直接使用导出名（不合法或冲突时回退 `sub_<VA>`），其余使用 IDA 风格 `sub_<VA>`，入口为 `entry_point`。
- 可读性：前向声明附带地址和指令数，函数定义前有地址/指令数注释，并追加一行摘要（`// calls: ...` 调用的子函数/API、`// strings: ...` 引用的字符串字面量）；局部变量命名为 `loc_XX`，栈槽为 `stk_XX`，参数为 `argN`；控制流尽量结构化为 `if/else`、`while`，必要时使用 `goto`，并清理空块与冗余标签。
- 生成代码可用 MSVC 编译：
  ```bat
  cl /TC /Fe:out.exe ping.c
  ```

覆盖与可读性实测：

- `ping.exe`：42 个函数，约 3148 行，MSVC 编译链接通过。
- 32 位 `notepad.exe`：352 个函数，约 24654 行，MSVC 编译链接通过。
- `version.dll`（x64，带导出）：79 个函数，约 4082 行，导出函数按原名输出（如 `GetFileVersionInfoSizeA`），MSVC 编译链接通过。

该输出面向“覆盖大多数函数 + 接近 IDA/Ghidra 的伪 C 阅读体验”，但不是完整 IDA/Ghidra 级语义恢复。

## 行为一致性边界与验证

无法对任意 PE 通用保证“编译后行为与原程序逐位一致”。真实程序还依赖完整 Windows 加载器语义、TLS/异常处理、PEB/TEB、真实栈地址、间接调用与 CRT 启动流程，而当前反编译仍使用局部变量模拟栈槽并依赖启发式控制流恢复。

当前实测：

- `ping.exe` 输出可用 MSVC 编译链接，映射加载器成功执行，进程退出码为 0；但标准输出为空，未还原原始 `ping` 的用法提示，行为尚未对齐。
- 32 位 `notepad.exe` 输出可编译链接，但映射后运行发生访问冲突，未通过运行验证。

因此原始映像映射只是提高忠实度的中间步骤，不构成逐位一致保证。

## 已知限制

- 栈槽仍是函数内 C 局部变量，取地址或跨函数传递时不等价于真实栈布局。
- TLS 回调、SEH/VEH、安全 Cookie 初始化、完整 CRT 启动和间接跳转表尚未完整恢复。
- 复杂 ABI、浮点、SIMD 反编译仍不保证与原始程序逐位行为一致。

## 目录结构

```text
Disasm/
  ConsoleApplication1.cpp   # 反编译器主体
  CMakeLists.txt           # CMake + 自动签名
  ConsoleApplication1.slnx # Visual Studio 解决方案
  ConsoleApplication1.vcxproj*
  Zydis.c / Zydis.h        # Zydis 4.0 单文件版
  DisasmSigningRoot.cer    # 代码签名公钥证书
```
