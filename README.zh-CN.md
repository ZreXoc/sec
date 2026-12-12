# sec

[English](README.md) · [PyPI](https://pypi.org/project/sops-sec/) · [版本发布](https://github.com/ZreXoc/sec/releases) · [Agent Skill](skills/sec/SKILL.md)

**只把密钥交给需要它的那条命令，不用在当前终端里 `export`。** `sec` 用 [SOPS](https://github.com/getsops/sops) 和 [age](https://age-encryption.org/) 加密本地 YAML 文件，支持 Linux 和 macOS，运行时只用 Python 标准库。

```bash
sec run github.GH_TOKEN -- gh repo list
```

这条命令让 `gh` 拿到 `GH_TOKEN`，同时从子进程环境里移除库中其他受管变量。当前终端的环境不变。即使程序把令牌写到了标准输出或错误输出，`sec run` 也会把匹配的值替换成 `[REDACTED:GH_TOKEN]`。

![查看分组后，只给一条命令注入 TOKEN；输出中的值被遮盖，其他组的变量不可见。](assets/demo.gif)

[安装](#安装) · [第一次使用](#第一次使用) · [迁移到服务器](#迁移到服务器) · [选择密钥](#选择密钥) · [管理密钥](#管理密钥) · [终端集成](#终端集成) · [排查问题](#排查问题) · [安全边界](#安全边界)

## 安装

任选一种方式。**包名是 `sops-sec`，命令是 `sec`。** 运行需要 Python 3.8+；从 Git 或源码包构建需要 Python 3.9+。

| 方式 | 安装 | 更新 |
| --- | --- | --- |
| uv | `uv tool install sops-sec` | `uv tool upgrade sops-sec` |
| pipx | `pipx install sops-sec` | `pipx upgrade sops-sec` |
| Git 软链接 | `git clone https://github.com/ZreXoc/sec.git && cd sec && ./install.sh` | 在仓库内执行 `git pull --ff-only` |

**还需要 Agent Skill？** 本地运行安装脚本时会默认链接 Skill。如果不想保留仓库，可先查看 [install.sh](install.sh)，再执行以下命令安装副本：

```bash
curl -fsSL https://raw.githubusercontent.com/ZreXoc/sec/main/install.sh | bash
```

默认入口是 `~/.local/bin/sec`，程序和 Skill 分别放在 `~/.local/share/sec/sec/` 和 `~/.agents/skills/sec/`。请确保 `~/.local/bin` 在 `PATH` 中。uv 和 pipx 只安装 CLI，需要 Skill 时可将 [skills/sec](skills/sec/) 复制到对应的技能目录。

<details>
<summary>安装脚本参数、更新和卸载</summary>

- 在本地仓库运行 `./install.sh` 默认使用软链接；`./install.sh --copy` 改为复制。复制安装的用户可重跑同一安装命令更新。
- 远程安装时，在 `bash -s --` 后传入参数，例如 `bash -s -- --ref v0.2.0 --no-skill`。`--ref` 选择要下载的源码版本，不改变安装脚本自身的版本。
- 用 `--bin-dir DIR` 和 `--skill-dir DIR` 指定目录。执行 `--uninstall` 时沿用原路径及 `XDG_DATA_HOME`。当前脚本只删除安装记录中仍匹配的文件。旧版没有安装记录时，请先备份与新安装冲突的文件。
- uv 和 pipx 分别使用 `uv tool uninstall sops-sec`、`pipx uninstall sops-sec`。卸载命令行工具不会删除密钥库，也不会撤销服务端凭据。

</details>

### 没有 sudo 怎么办？

日常加解密只需要 `sops`。生成新身份时还需要 `age-keygen`；已有匹配的 age 私钥时，SOPS 可以直接使用它。系统有包管理器时，也可以用 `brew install sops age` 或 `sudo pacman -S sops age` 安装。

**PyPI 0.2.0 尚不包含 `sec deps` 和交互下载提示。** 使用这些功能需要安装包含它们的源码版本。可用 `sec --help` 确认当前版本是否支持。

```bash
sec deps                      # 查看实际使用的路径，不下载
sec deps install              # 只补齐缺少的工具
sec deps install sops         # 已有私钥：只装 SOPS
sec deps install age-keygen   # 只装密钥生成工具
```

交互式 `sec init` 会一次列出所需的缺失工具，输入 `y` 才下载，直接回车则取消。无人值守的脚本应先安装依赖。下载器支持 Linux 和 macOS 的 x86_64、ARM64，从 GitHub Releases 获取固定版本并校验 SHA-256。`sec` 优先使用 `PATH` 中的程序，再查找私有目录 `~/.local/share/sec/bin/`，不会修改 `PATH` 或覆盖已有工具。

## 第一次使用

**只在新建密钥库时执行这一节。** 如果你已经有密钥库，请直接看[迁移到服务器](#迁移到服务器)。

```bash
sec init
sec check
sec set demo TOKEN -m 'Local demo' -e 1h
```

出现隐藏输入提示后，输入一次性的示例值 `demo-only-123`。密钥值不作为命令参数传入。然后查看键名、观察脱敏效果，最后清理示例：

```console
$ sec ls demo
[demo]
  TOKEN  (59min)  # Local demo
$ sec run --strict demo.TOKEN -- sh -c 'echo "token=$TOKEN"'
token=[REDACTED:TOKEN]
$ sec unset demo.TOKEN
Removed demo.TOKEN
```

剩余时间以实际输出为准。`sh -c '...'` 外层用单引号，是为了让 `$TOKEN` 在注入后的子进程里展开。实际使用时优先选择能直接读取环境变量的程序，不要通过打印真实密钥来验证注入。

`sec init` 还会创建占位键 `default.EXAMPLE_KEY`，不需要时可用 `sec unset default.EXAMPLE_KEY` 删除。**请单独备份 age 私钥。`sec init --force` 会覆盖密钥库和 `.sops.yaml`，不能用来升级或修复。**

## 迁移到服务器

1. 同步 `~/.config/secrets/env.sops.yaml` 和同目录的 `.sops.yaml`。前者是密文，后者是 SOPS 的接收方配置。
2. 通过独立的安全渠道部署匹配的 age 私钥。不要把 `~/.config/sops/age/keys.txt` 提交到 Git。
3. 安装 SOPS，检查权限和解密状态。**不要重新初始化。**

```bash
chmod 600 ~/.config/secrets/env.sops.yaml ~/.config/sops/age/keys.txt
sec check
sec ls --no-decrypt
```

服务器无法访问 GitHub 时，也可以自行把 SOPS 可执行文件放进 `PATH`，不必使用内置下载器。

## 选择密钥

**分组**存放密钥，**链接**让其他组复用同一份值，**目标**决定本次选哪些键。键名必须是合法的环境变量名，并且全库唯一。组名与键名相同时，裸名称优先匹配组；要明确指定单个键，请写 `组名.键名`。

| 目标 | 选择范围 |
| --- | --- |
| `github.GH_TOKEN` | `github` 组中可用的一个键 |
| `GH_TOKEN` | 按全局键名选择一个键 |
| `worker` | `worker` 自有及通过链接继承的全部键 |
| `worker,ops.DEPLOY_TOKEN` | 逗号分隔，取多个目标的并集 |
| `all` | 全库所有键，日常调用尽量避免 |

### 跨组复用，不复制密钥

```bash
sec set github GH_TOKEN -m 'GitHub CLI'
sec link worker github.GH_TOKEN
sec ls worker                  # 查看直接条目和链接定义
sec explain worker             # 展开后查看键名、来源、路径和过期状态
sec explain worker --json      # 供脚本读取，不含密钥值
sec run --strict worker -- gh repo list
```

![将 GitHub 令牌链接到 worker，再用 sec explain 查看实际来源。](assets/links.gif)

`sec link worker github` 会继承整个分组，**包括以后新增的键**。如果只需要一个令牌，建议链接单键。源键轮换或过期后，链接会随之生效；循环链接会被拒绝。

- `sec link`：列出链接关系。
- `sec link -d worker github.GH_TOKEN`：移除这一条链接。
- `sec link -d worker`：清空 `worker` 引用的链接，不删除源键。

### 选哪种运行方式？

| 场景 | 命令 | 输出脱敏 |
| --- | --- | --- |
| 一次性脚本或 Agent 调用 | `sec run github.GH_TOKEN -- gh repo list` | 是 |
| 凭据不完整就不要启动 | `sec run --strict github.GH_TOKEN -- gh repo list` | 是 |
| 需要直接控制终端的交互程序 | `sec exec github -- gh auth status` | 否 |
| 连续执行多条命令 | `sec shell github`，完成后 `exit` | 否 |
| 临时改变当前终端的环境 | `sec use github`，完成后 `sec clear` | 否 |

目标不存在时，两种 `run` 模式都会报错。默认模式遇到过期键会警告、跳过，然后继续启动程序。**`run --strict`** 在选中集合为空、存在空值或任一选中键已过期时拒绝启动。它无法推断应用需要哪些变量，必需的键应显式写出。`--strict` 放在目标**之前**，`--` 后面是子命令及其参数。

## 管理密钥

### 轮换、注释和过期时间

```bash
sec set github GH_TOKEN                  # 在提示符下输入新值
sec set github GH_TOKEN -e 7d            # 直接回车保留原值，只更新有效期
sec set github GH_TOKEN -m 'Read only'   # 同理，只改注释
sec set github GH_TOKEN -e never -m ''   # 回车清除有效期和注释
sec ls --expires-within 7d               # 仍有效、未来 7 天内到期
sec ls --expired
sec unset --expired --dry-run            # 预览将删除哪些键
```

![筛选已过期的键，并预览清理范围，不实际删除。](assets/expiry.gif)

- `-e` 支持相对时长（`12h`、`1h30min`）、本地日期（当天结束时到期）和 ISO 时间戳（如 `2030-01-01T00:00:00Z`）。只轮换值会保留原有效期。过期只会阻止后续注入，不能清除运行中进程的环境，也不会撤销服务端的令牌。
- `sec ls --json` 输出可用的注释和过期信息；`--no-decrypt` 只读可见的文件结构。过期筛选需要解密。`sec ls worker --expired` 包含继承的键，不指定组时则按原始归属列出。
- `sec unset --expired github` 经确认后只清理**归属于** `github` 的过期键。无人值守且已确认范围时才加 `-y`。`sec unset github.GH_TOKEN` 会立即删除单键。删除时自动清理空组和悬空链接。

### 从文件导入

```bash
sec import github .env --keys GH_TOKEN --strict --dry-run
sec import github .env --keys GH_TOKEN --strict
```

`import` 从文件读取 `KEY=VALUE` 或 `export KEY=VALUE`，文件名写 `-` 表示从标准输入读取。它不会执行 shell 代码。默认模式会跳过无法识别的行和空值，部分表达式可能被原样保存。

**`import --strict`** 只接受简单的单行字面量赋值。遇到不支持的语法、空值、缺失的指定键时，整次导入在写入前停止。即使指定 `--keys`，也会检查整个输入文件。

已有键默认跳过。`--overwrite` 只能覆盖目标组中的同名键，不会移动其他组的键。导入不会删除明文源文件，建议先用 `sec check` 验证，再处理旧文件。

### 手动编辑与复制

`sec edit` 通过 SOPS 在编辑器中打开解密后的 YAML。需要手动粘贴时，可用 `sec get -c --ttl 30 github.GH_TOKEN`。30 秒后，只有剪贴板内容未变时才会尝试清空。清理不保证成功，也不会清除剪贴板历史。

支持 Wayland（`wl-copy`，使用 TTL 还需 `wl-paste`）、macOS（`pbcopy` / `pbpaste`）、`xclip` 和 `xsel`。`sec get --print` 仅允许向交互终端显示明文。与注入不同，`get` 遇到过期键会警告，但仍允许取值。

## 终端集成

### 当前终端或项目目录

按所用 Shell 选择**一行**写入配置文件，然后打开新终端：

```bash
eval "$(sec hook bash)"   # ~/.bashrc
# 或
eval "$(sec hook zsh)"    # ~/.zshrc
```

`sec use github` 将变量导出到当前终端，后续启动的子进程也会继承。`sec clear github` 按目标取消设置。无参数的 `sec clear` 会清除所有受管变量，还包括通过本次 Hook 导出、后来已从库中删除的键。它不会恢复导出前的旧值。只跑一条命令时，优先用 `sec run`。

如果使用 [direnv](https://direnv.net/)，在可信项目的 `.envrc` 中写入 `eval "$(sec env github)"`，审核后执行 `direnv allow`。`sec env --export` 会输出**包含明文值的 shell 赋值语句**，`sec env --unset` 输出 `unset` 语句；单独运行都不会修改父进程环境。

### 每次启动某个 CLI 时自动注入

同一个工具选一种包装方式即可。两者都直接执行原程序，**不对输出脱敏**。

- **只在交互终端使用：** 将普通 Hook 换成 `eval "$(sec hook zsh -w gh:github.GH_TOKEN)"`。Bash 用户将 `zsh` 换为 `bash`。多个工具可重复传入 `-w`。
- **IDE、cron 也要生效：** `sec shim gh github.GH_TOKEN` 在 `~/.local/bin` 创建同名包装脚本。该目录要排在真实 `gh` 所在目录之前，且 `PATH` 中能找到 `sec`。用 `sec shim` 查看，`sec shim -d gh` 删除。可用 `--bin-dir DIR` 更换目录，慎用 `--force`，它可以覆盖非本项目的程序。

当密钥库或身份文件不可用时，包装器可能直接启动原程序，不再按范围注入。必须有凭据才能执行的任务应使用 `sec run --strict`。

## 排查问题

| 现象 | 处理方法 |
| --- | --- |
| 找不到 `sec` 或某个子命令 | 运行 `type -a sec`、`sec --version` 和 `sec --help`，检查 `PATH` 前面是否有旧版本。 |
| 看得到键名，但注入失败 | `sec ls` 可以退回到只读可见结构。用 `sec check` 验证权限、解密、元数据和链接。 |
| 缺少预期的变量 | 用 `sec explain worker` 查看选择范围和过期状态，再检查拼写和 shell 引号。 |
| `sec use` 提示 Hook 未启用 | 在当前终端加载 Hook，不要在子脚本中执行。 |
| 程序丢失颜色或交互提示 | `run` 通过管道捕获输出。确认可以接受未脱敏输出后，改用 `exec`。 |

| 配置项 | 默认值或用途 |
| --- | --- |
| `SEC_FILE` | `~/.config/secrets/env.sops.yaml`，`.sops.yaml` 放在同目录 |
| `SOPS_AGE_KEY_FILE` | `~/.config/sops/age/keys.txt` |
| `SOPS_AGE_KEY` | 传给 SOPS 的内联 age 私钥，不要写进 shell 启动文件 |
| `XDG_BIN_HOME` | 默认 `~/.local/bin`，用于安装入口和 shim |
| `XDG_DATA_HOME` | 默认 `~/.local/share`，用于程序副本和私有依赖 |

## 安全边界

- SOPS 先解密整个库，`sec` 再筛选要传给子进程的键。筛选限制的是**注入范围**，不是同一系统用户的文件读取权限。非受管环境变量仍会继承；默认会移除继承的内联 `SOPS_AGE_KEY`。
- `run` 分别扫描标准输出和错误输出，能跨读取分块匹配选中的非空原文、标准百分号编码和标准 Base64。短值也可能遮盖普通日志。写入文件、命令行参数、其他编码和分散在两个输出流中的片段不受保护。不可信程序仍需沙箱或独立账号。
- 密文文件中的组名和键名可见，注释可能出现在列表里。不要把密钥写进名称、注释、命令行参数或 shell 历史。
- 修改密钥库时，`sec` 使用协作锁，在校验临时密文后原子替换原文件。外部编辑器和同步程序不遵守此锁。SOPS 编辑过程中会创建临时明文文件，如有需要，可将 `TMPDIR` 指向私有内存文件系统。

[MIT 许可证](LICENSE)
