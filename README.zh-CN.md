[![CI](https://github.com/jgsliu7/offline-authenticator-for-chrome/actions/workflows/ci.yml/badge.svg)](https://github.com/jgsliu7/offline-authenticator-for-chrome/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

# 离线验证器（Offline Authenticator for Google Chrome™）

离线验证器是一个免费开源的两步验证码工具，也就是 2FA / MFA 验证器。它和手机上的谷歌验证器（Google Authenticator）算的是同一种动态口令（TOTP），只是装在谷歌浏览器（Chrome）、Edge 这类浏览器的工具栏里，点一下账号，验证码就复制好了。数据加密后存在本机，不联网，不同步，也不用注册账号。装上就能用，不需要先设密码。

[English](README.md)

![弹窗](docs/screenshots/popup.png)

## 为什么再写一个

大多数验证器扩展功能太多，要的权限也太多。这一个只做一件事，代码两千行左右，一个下午就能看完：

- **数据加密后存在本机。** 密钥和账号名都用 AES-256-GCM 加密，单看文件是一堆乱码。默认不用设主密码：加密用的密钥由扩展随机生成，存在它自己的存储区里，其余就靠你电脑的登录密码。想更保险，可以在设置里加一个主密码，密钥就改由主密码算出来（PBKDF2-HMAC-SHA256，310 万次迭代），这时磁盘上不会留下任何能解开数据的东西。两种方式各能防住什么，见[安全说明](SECURITY.md)。
- **它连不了网。** 扩展的内容安全策略只允许加载自己的脚本和样式，其余请求一律由浏览器拦掉。这不是一句承诺，是浏览器强制执行的。
- **只要一个权限。** `storage`，用来存加密后的数据。它不申请访问任何网站，不往网页里插脚本，也没有后台程序，所以安装时不会弹权限警告。
- **没有第三方库。** 两千行左右的普通 JavaScript，加密用浏览器自带的 WebCrypto，不需要编译打包。
- **不会被绑死。** 备份文件的格式写成了[文档](docs/FORMAT.md)，逐字节都有说明；仓库里还有一个[独立的 Python 脚本](tools/recover.py)，不装扩展也能读备份。

## 安装

### 从 Chrome 应用商店

还没有上架。上架之前，可以用“加载已解压的扩展程序”的方式安装。

### 加载已解压的扩展程序

1. 下载[最新版本](../../releases)并解压，或者克隆本仓库。
2. 打开 `chrome://extensions`，打开右上角的**开发者模式**。
3. 点**加载已解压的扩展程序**，选解压出来的那个文件夹；如果是克隆的仓库，选 `extension` 文件夹。
4. 在拼图图标菜单里把**离线验证器（适用于 Google Chrome™）**固定到工具栏。

Chrome、Edge（`edge://extensions`）和其他 Chromium 内核的浏览器都能用，Firefox 和 Safari 不行。开发者模式要一直开着，Chrome 每次启动都会提醒一次，关掉提醒就行。还有一点要注意：这个文件夹之后不要挪位置。Chrome 是按文件夹的路径来认扩展的，路径变了，它就当成另一个扩展，原来存的数据也看不到了。

**换到商店版，或者换电脑。** 先导出一份加密备份（见下文），再到新的那一份里导入。“加载已解压”装的和从商店装的，在 Chrome 看来是两个不同的扩展，数据各存各的。

**卸载**会把扩展保存的内容全部删掉。只有你自己导出过的备份还在，备份文件在你当时放的地方。

## 用法

**第一次启动。** 屏幕上会写明扩展保存哪些数据，看完点同意就能用了，不用设密码。如果想要密码，管理页里有「主密码」一栏，那里写了设了以后能多防什么；设好之后再选多久问一次。主密码忘了，账号就找不回来，除非导出过备份，所以设了密码请记得备份。

**添加账号。** 点**添加账号**，粘贴密钥（也叫种子），就是服务的二维码下面那串字母和数字。也可以把整条 `otpauth://` 链接直接贴进去，名称、位数和周期会自动填好。账号名称可以用任何语言的文字，但不能有换行或看不见的字符，因为导入的文件可能用这些字符把一个服务写成另一个。最多保存 1,000 个账号。

**复制验证码。** 点一下那一行就复制了。在筛选框里输入可以缩小列表；`↑` `↓` 在列表里上下移动，`Enter` 复制，`Esc` 清空筛选。设了主密码的话，按 `Ctrl+L`（Mac 上是 `Cmd+L`）会立刻锁定，弹窗和管理页里都能按。

**编辑账号。** 点那一行右边的铅笔，可以改名、查看密钥和 `otpauth://` 链接，或者删除。设了主密码的话，查看密钥要再输一次密码，因为密钥不像验证码那样会过期，从这个画面复制走的东西也一样。删除后有几秒钟可以撤销。

**备份、导入和设置。** 点工具栏上的滑块按钮，会在一个新标签页里打开管理页：

- *加密备份*：下载一个包含全部账号的文件，文件用密码加密。有主密码就用主密码，没有主密码就给这个文件单独设一个。电脑坏了、换电脑，都只能靠这个文件找回账号，所以请存一份在安全的地方。
- *导入*：可以导入备份文件、1.x 版本的 `accounts.js`（在旧版扩展的文件夹里），也可以直接粘贴 `otpauth://` 链接，一行一条。可以加在现有账号后面，也可以替换掉现有的；设了主密码的话，替换要先输入主密码。
- *主密码*（设置、修改或去掉）、*锁定*（锁定策略，只有设了主密码才有）和*重置*。重置要输入一个词确认，然后删掉全部账号。

### 不装扩展读取备份

```sh
python3 tools/recover.py show backup.json                 # 按名称列出账号
python3 tools/recover.py show backup.json --codes         # 连同当前的验证码
python3 tools/recover.py show backup.json --secrets       # 连同密钥
python3 tools/recover.py create new.json --accounts accounts.json   # 从 JSON 生成备份
```

`accounts.json` 是一个 JSON 数组，每项有 `name` 和 `secret`；`id`、`issuer`、`account`、`digits`、`period`、`algorithm` 可以不写。`create` 不会覆盖已有的文件，要覆盖得加 `--force`。

这个工具只要求 Python 3.9 或更新的版本，不用安装别的包，AES-GCM 的实现是它自带的。

## 安全性简述

默认不设主密码的时候，加密只防一件事：保险库文件或备份文件单独流出去，别人打不开。至于有人直接用你的电脑、打开你的浏览器，那要靠电脑的登录密码来挡，和配置目录里的其他文件一样。

设了主密码，会多防一层：浏览器配置目录、它的备份、不小心拷走或发出去的文件夹，里面存着的密钥副本没有主密码就读不出来。有一个例外：刚设完密码的那段时间，浏览器可能还留着旧数据，这部分是读得出来的。

不管设不设主密码，有两样东西都防不了：能直接用你这个浏览器的人，以及已经以你的身份运行起来的恶意软件。完整的说明见 [SECURITY.md](SECURITY.md)。扩展怎么处理你的数据见 [PRIVACY.md](PRIVACY.md)：所有数据都只存在这台设备上。

## 开发

需要 Node 22 或更新（浏览器测试用到它内置的 `WebSocket`）、Python 3.9 或更新，以及 Google Chrome。

```sh
npm ci
npm test            # 全部测试，约两分钟
npm run lint
npm run build       # 生成给应用商店用的 dist/offline-authenticator-<版本>.zip
```

CI 在 macOS、Linux、Windows 上跑同样的测试。商店截图由 `tools/compose_screenshots.py` 合成，它需要 Pillow（`python3 -m pip install Pillow`），只有这一步用得到。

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

[Apache-2.0](LICENSE)。常见口令表来自 [SecLists](https://github.com/danielmiessler/SecLists)，见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。隐私政策有[中文版](PRIVACY.zh-CN.md)。Google Chrome 是 Google LLC 的商标，使用该商标须遵循 Google Permissions（Google 的品牌使用许可规定）。
