# Disasm

基于 Zydis 4.0 的轻量 PE 反编译器。项目从零实现 PE 解析、函数发现、控制流结构化与伪 C 输出，除仓库内自带的 `Zydis.h` / `Zydis.c` 外没有其他第三方依赖。

生成的 C 文件默认绑定真实 Win32 API，并由 `main()` 调用原始 PE 入口。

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

- 外部 API 保留原始 C 调用形式，例如 `GetAddrInfoW(...)`；通过 `init_apis()` 动态绑定真实函数。
- 局部变量命名为 `loc_XX`，栈槽为 `stk_XX`，参数为 `argN`。
- 默认只输出入口可达函数，控制流尽量结构化为 `if/else`、`while`，必要时使用 `goto`。
- 生成代码可用 MSVC 编译：
  ```bat
  cl /TC /Fe:out.exe ping.c
  ```

## 已知限制

- 内存访问通过内部模拟 `memory[]` 数组完成，不是原始 PE 映像。
- faithful 模式会真实调用入口；对 notepad 这类 GUI 程序会进入长循环，运行超时是预期行为。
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
