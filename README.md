# dr2c-mod-loader

A [Frida](https://frida.re/)-based mod loader for [Death Road to Canada](http://store.steampowered.com/app/252610).

It injects your mod into the game at runtime — no need to modify the original files — and works on both **desktop** and **Android**. It can also repackage the game into a mod-bundled APK, or compile the loader into a single standalone executable.

---

## PC / iOS / Android 汉化扩展（2026-10）

本分支包含三端运行实现及必要构建工具。中文更新内容见
[CHANGELOG.md](./CHANGELOG.md#未发布---2026-10-16)。测试、诊断入口和生成产物不纳入源码提交。

Windows 的资源模组应声明 `"dr2cRuntime": "resources-only"`，由原版补丁加载器处理；
该声明不让 Android 跳过模组自身脚本。iOS 使用宿主加载器，不执行模组包内的 PC/Android JS。
Windows 的 padded 字体来自原版补丁，不能随所选资源模组切换路径。

正式 iOS 构建使用 `npm run build:ios-unified-release`；它需要自备合法的干净砸壳游戏包、
匹配的 Gadget、gum-graft 和 Xcode iOS SDK。Android 共存构建使用
`utils/build-android-coexist-set.js`，需另行准备该脚本列出的 APK、Java 工具及本地签名材料。
这些外部输入不包含在仓库内；具体版本偏移和 ABI 必须与实现相匹配。

通用 `npm run build` 会重新生成 `dist/main.js`，不要用它覆盖 PC 补丁中已有的旧版
约 1.8 MB 启动器；该 PC 部署仍由旧启动器读取更新后的根加载器 `index.js`。
构建命令不是跨版本通用的游戏安装器。

Windows 的 `font_ucs2_12x12_padded.png` 由同目录原字体加边缘扩展生成，
沿用 [原字体许可证](./assets/font_ucs2_12x12.png.LICENSE)。

---

## Install & Run

Download the latest release from the [Releases page](https://github.com/sevenshape/dr2c-mod-loader/releases).

### Android

1. Get a mod framework like [LSPatch](https://github.com/7723mod/NPatch) or [LSPosed](https://github.com/vectordotdev/vector)
2. Use it to install **modloader.apk** into your DR2C game.

### Desktop

```bash
# Windows (x64)
./dr2c-mod-loader-win32-x64.exe

# macOS (Intel only) — M1 / M2 / M3 / M4 Macs are not yet supported
# You may need to disable SIP before running.
chmod +x ./dr2c-mod-loader-darwin-x64 && ./dr2c-mod-loader-darwin-x64

# Linux (x64)
chmod +x ./dr2c-mod-loader-linux-x64 && ./dr2c-mod-loader-linux-x64
```

---

## Development

### Requirements

- [Node.js](https://nodejs.org/) + npm
- [Python](https://www.python.org/) + [pipx](https://pipx.pypa.io/) — `postinstall` installs `frida-tools` via pipx
- [Frida](https://frida.re/), [Deno](https://deno.com/)
- Android SDK platform-tools (`adb`) and JDK + Gradle, for Android/APK targets

Android targets generally need a **rooted device or emulator** so Frida can attach.

### Setup

```bash
git clone https://github.com/sevenshape/dr2c-mod-loader.git
cd dr2c-mod-loader
npm install          # postinstall installs frida-tools via pipx
npm run which        # verify the frida / frida-compile toolchain
```

### Build & run

```bash
npm run build                 # compile index.js -> dist/main.js and assemble dist/
npm run build:package         # build + bundle the mod into a distributable .zip

npm run dev                   # load the mod into the running desktop game
npm run dev:android           # attach to com.noodlecake.drtc on a connected device

npm run pck                   # compile a standalone binary via Deno
```

`*:package` variants of `dev` / `dev:android` run against the packaged build.

### DeathForth 汉化构建

| 命令 | 读取 | 写入 | 用途 |
|---|---|---|---|
| `npm run build:df` | 游戏目录 `deathforth/` | 仓库 `assets/dr2c/` | 生成插桩后的 `.df` 与翻译模板 |
| `npm run build:df:copy` | 游戏目录 `deathforth/`、`gfx/` | 仓库 `assets/dr2c/` | 先复制完整原版文件，再执行 `build:df` |
| `npm run build:df:update` | 仓库 `assets/` | 游戏目录 `assets/` | 执行 `build:df` 后部署到 Steam 游戏目录 |

游戏目录指 Steam 默认库中的 `steamapps/common/DeathRoadToCanada`，由注册表中的 Steam
安装路径推出；装在其他 Steam 库的游戏不会被找到，需用 `--source` 指定。

**`build:df`**（`node utils/build-df.js`）

- 扫描原版 `.df`，在可翻译文本处插入 `i18n.*` 词，保持可执行字符串、`$perk`/`$trait`
  身份值不变。
- 只写出实际被改动的 `.df`，路径为 `assets/dr2c/deathforth/...`；另写
  `assets/dr2c/data.json`（提取结果与错误列表）和 `assets/dr2c/i18n/en.json`（翻译模板）。
- 默认**不生成** `zh.json`。要复用已有中文翻译，需显式传参：

  ```bash
  npm run build:df -- --baseline-zh path/to/zh.json --lang assets/lang.json
  ```

  只有 id、源 token 及字符串/代码槽布局完全一致的条目才会复用，其余保留英文原文。
- 其他参数：`--source <dir>` 指定原版 deathforth 目录，`--output <dir>` 指定输出目录
  （默认 `assets/dr2c`），`--identity-lang <lang>` 指定身份值目标语言（默认 `zh`）。
- 不清理输出目录：上次生成、这次已不需要的文件会保留。

**`build:df:copy`**（`node utils/build-df.js --copy`）

- 先把游戏的整个 `deathforth/` 和 `gfx/` 复制到 `assets/dr2c/`，再执行与 `build:df`
  相同的生成步骤。
- 结果是一份完整的资源目录：未改动的 `.df` 和全部贴图也在其中，可直接作为独立资源模组打包；
  同时会把之前手改过的同名文件**覆盖回原版**。
- 复制总是读游戏目录；`--source` 只影响生成步骤，不影响复制来源。
- 首次准备资源模组、或游戏更新后需要整体同步时使用；日常只改插桩逻辑时用 `build:df`。

**`build:df:update`**（`build:df` + `dev:fast:update:assets`）

- 生成后把仓库的**整个** `assets/`（含 `dr2c/`、`lang.json`、字体图集）复制到
  `<游戏目录>/assets/`。Windows 上加载器从该目录读取重定向资源，重启游戏即可测试。
- 仅支持 Windows（通过 `reg query` 找 Steam）；只覆盖同名文件，不删除游戏目录中多余的旧文件。
- 不会写入 `mods/` 下已安装的资源模组；若启用了 `resources-only` 模组，游戏读的是该模组的资源，
  需要另行替换。

### Build an APK

```bash
npm run init:android          # one-time: scaffold the Capacitor Android project
npm run build:apk             # -> ./build/modloader.apk
npm run install:apk           # install on a connected device

npm run dev:apk               # full loop: build, install, relaunch, tail Xposed logs
npm run dev:apk:reload        # relaunch and tail logs only (no rebuild)
```

---

## Disclaimer

Unofficial, fan-made tool — not affiliated with or endorsed by Rocketcat Games, Madgarden, or Noodlecake Studios. Use only with a copy of the game you own, and at your own risk.

## License

The mod-loader source code is licensed under the [ISC License](./LICENSE).

`assets/font_ucs2_12x12.png` is a bitmap derived from
[Fusion Pixel Font](https://github.com/TakWolf/fusion-pixel-font) by TakWolf,
licensed under the SIL Open Font License 1.1. The full license text is
included at
[assets/font_ucs2_12x12.png.LICENSE](./assets/font_ucs2_12x12.png.LICENSE).
