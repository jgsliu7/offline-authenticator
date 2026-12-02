[![CI](https://github.com/jgsliu7/offline-authenticator/actions/workflows/ci.yml/badge.svg)](https://github.com/jgsliu7/offline-authenticator/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

# 离线验证器（Offline Authenticator）

工具栏里的动态验证码，落盘即加密，不用设密码。完全离线：不需要账号，不同步，不能联网，只有一个权限。

[English](README.md)

![弹窗](docs/screenshots/popup.png)

## 为什么再造一个

大多数验证器扩展做得比你需要的多，要的权限也比应该要的多。这一个只做一件事，一个下午就能把代码读完：

- **落盘即加密，而且简单。** 密钥和账号名用 AES-256-GCM 封存。默认的加密密钥来自扩展自己保存在旁边的一串随机数，所以单独拿到保险库文件的人只能看到乱码；保护整体的是你电脑的登录。想更稳妥，设置里可以加一个主密码：密钥改由它派生（PBKDF2-HMAC-SHA256，310 万次迭代），任何能解开保险库的东西都不会写进磁盘。各自能防什么，[安全说明](SECURITY.md)写得一清二楚。
- **连不了网。** 内容安全策略只放行扩展自己的脚本和样式，任何请求、任何形式都由浏览器本身拦下。这是被强制的，不是口头承诺。
- **只有一个权限。** `storage`，用来保存加密后的保险库。没有站点权限，没有内容脚本，没有后台程序。安装时不弹任何权限警告。
- **零依赖。** 约两千行普通的 JavaScript，只靠浏览器自带的 WebCrypto。没有构建步骤，没有打包器，扩展里没有第三方代码。
- **不会把你锁死。** 备份格式[逐字节写成了文档](docs/FORMAT.md)，另有一个[独立的 Python 工具](tools/recover.py)，不装扩展也能读备份。

## 安装

### 从 Chrome 应用商店

还没有上架。上架之前，可以用“加载已解压的扩展程序”的方式安装。

### 加载已解压的扩展程序

1. 下载[最新版本](../../releases)并解压，或者克隆本仓库。
2. 打开 `chrome://extensions`，打开右上角的**开发者模式**。
3. 点**加载已解压的扩展程序**，选解压出来的那个文件夹；如果是克隆的仓库，选 `extension` 文件夹。
4. 在拼图图标菜单里把**离线验证器**固定到工具栏。

Chrome、Edge（`edge://extensions`）和其他 Chromium 内核的浏览器都可以；Firefox 和 Safari 不行。开发者模式要一直开着，Chrome 每次启动都会提醒一次，关掉提醒就行。文件夹不能挪走：扩展的身份是由文件夹的位置决定的，挪了位置就等于换了一个扩展，里面是空的。

**换到商店版，或者换电脑。** 先导出一份加密备份（见下文），再到新的那份里导入。“加载已解压”的那份和商店版在 Chrome 看来是两个不同的扩展，数据各存各的。

**卸载**会删除扩展保存的全部内容，除了你导出的备份，没有别的退路。备份文件留在你放它的地方。

## 用法

**第一次启动。** 读一读扩展保存什么，点同意，就完成了，不用设密码。想要密码的话，管理页里有「主密码」一栏，说明了它能多保护什么；设好以后再选什么时候询问。忘记主密码后，没有备份就找不回账号，所以请导出一份备份。

**添加账号。** 点**添加账号**，粘贴密钥（也叫种子），也就是服务的二维码下面那串字母和数字。也可以直接粘贴整条 `otpauth://` 链接，名称、位数和周期会自动填好。名称可以用任何语言的字母，但不能有换行或看不见的字符：导入的文件可能用它们冒充别的发行方。最多保存 1,000 个账号。

**复制验证码。** 点那一行。在筛选框里输入可以缩小列表；`↑` `↓` 在列表里移动，`Enter` 复制，`Esc` 清空筛选。设了主密码时，`Ctrl+L`（或 `Cmd+L`）立即锁定，弹窗和管理页都有效。

**编辑账号。** 点那一行右侧的铅笔，可以改名、查看密钥和 `otpauth://` 链接、删除。设了主密码时，查看密钥要再输一次：密钥不像验证码那样会过期，从那个画面复制走的内容也不会。删除后有几秒钟可以撤销。

**备份、导入和设置。** 工具栏上的滑块按钮会在标签页里打开管理页：

- *加密备份*：下载一个包含全部账号的文件，用密码加密：有主密码就用主密码，没有就请你为这个文件设一个。请妥善保存一份。设备出问题时只能靠它找回，换电脑也要靠它。
- *导入*：可以读备份文件、1.x 版本的 `accounts.js`（它在那份旧扩展的文件夹里），或者粘贴的 `otpauth://` 链接（每行一条）。可以加到现有账号后面，也可以替换；设了主密码时，替换需要输入它。
- *主密码*（设置、修改或去掉）、*锁定*（锁定策略，仅在有主密码时）和*重置*，重置要输入一个词确认，然后删除全部账号。

### 不装扩展读取备份

```sh
python3 tools/recover.py show backup.json                 # 按名称列出账号
python3 tools/recover.py show backup.json --codes         # 连同当前的验证码
python3 tools/recover.py show backup.json --secrets       # 连同密钥
python3 tools/recover.py create new.json --accounts accounts.json   # 从 JSON 生成备份
```

`accounts.json` 是一个 JSON 数组，每项有 `name` 和 `secret`；`id`、`issuer`、`account`、`digits`、`period`、`algorithm` 可以不写。`create` 不会覆盖已有的文件，要覆盖得加 `--force`。

只需要 Python 3.9 或更新版本，不需要别的。工具自己带着 AES-GCM 的实现。

## 安全性简述

默认情况下，扩展只防一件事：保险库文件或备份文件单独泄露。其余的由你电脑的登录保护，和配置目录里的其他文件一样。设了主密码，它还会保护磁盘上那些密钥副本：浏览器配置目录、它的备份、被误拷或误发的文件夹。只有一个例外：设好密码后的一段时间里，浏览器可能还留着之前的旧文件，那些读得出来。两者都防不了能用你这个浏览器的人，也防不了已经以你的身份在运行的恶意程序。完整的模型见 [SECURITY.md](SECURITY.md)，扩展如何处理你的数据见 [PRIVACY.md](PRIVACY.md)，一句话：数据只留在你的设备上。

## 开发

需要 Node 22 或更新（浏览器测试用到它内置的 `WebSocket`）、Python 3.9 或更新，以及 Google Chrome。

```sh
npm ci
npm test            # 全部测试，约两分钟
npm run lint
npm run build       # 生成给应用商店用的 dist/offline-authenticator-<版本>.zip
```

CI 在 macOS、Linux、Windows 上跑同样的测试。商店截图由 `tools/compose_screenshots.py` 合成，它需要 Pillow（`python3 -m pip install Pillow`），别的东西都不需要。

| 测试 | 检查什么 |
| --- | --- |
| `static` | 读代码就能查的规则：只有一个权限、不能联网、翻译完整、没有不安全的页面构建、文件夹里没有多余文件 |
| `totp` | 对照 RFC 4226、RFC 6238、RFC 4648 的测试向量验证验证码和 Base32 |
| `vault` | 密钥派生和加密，由 Node 自带的加密库当独立裁判；被篡改和畸形的文件必须被拒绝；一个页面不能覆盖另一个页面的改动 |
| `interop` | 扩展和恢复工具能读彼此写的文件，拒绝同样的文件 |
| `pages` | 界面，逐页，中文和英文各一遍 |
| `extension` | 在真实的 Chrome 里装上扩展：存储、安全策略、本地化、锁定能到达每一个打开的页面、重启后的锁定、真实文件的导出导入，以及磁盘上从不出现明文 |
| `recover` | 恢复工具 |

浏览器测试会用自己的临时配置启动独立的无界面 Chrome，不碰你正在用的浏览器。只跑一项用 `node tests/run.mjs pages`。Chrome 不在常见位置时设置 `CHROME`。

目录结构：`extension/` 是发布的内容，`tools/` 是恢复工具和构建脚本，`tests/` 是测试，`docs/` 是[备份格式](docs/FORMAT.md)和[架构说明](docs/ARCHITECTURE.md)。欢迎贡献，规则不多，见 [CONTRIBUTING.md](CONTRIBUTING.md)。

发现安全问题请私下报告：[SECURITY.md](SECURITY.md)。

## 许可证

[Apache-2.0](LICENSE)。常见口令表来自 [SecLists](https://github.com/danielmiessler/SecLists)，见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。隐私政策有[中文版](PRIVACY.zh-CN.md)。
