# sec

[English](README.md)

用 `sops` + `age` 加密管理环境变量和 API Key，替代明文 `.zshenv` / `.env`。
按需只注入单个命令或 CLI 所需的密钥，剥离无关变量并对输出自动脱敏。

![sec demo](assets/demo.gif)

```console
$ sec ls
[llm]
  OPENAI_API_KEY    # OpenAI API
  DEEPSEEK_API_KEY  # DeepSeek API

[ops]
  DEPLOY_TOKEN      # Production deploy key

$ sec run ops -- sh -c 'echo "token=$DEPLOY_TOKEN"'
token=[REDACTED:DEPLOY_TOKEN]

$ sec shim codex llm          # codex 启动时动态注入 llm 组，改密钥无需重启 shell
$ sec use ops && sec clear    # 临时导出到当前 shell 并一键清除
```

## 安装

### 一键安装（推荐）

```bash
curl -fsSL https://raw.githubusercontent.com/ZreXoc/sec/main/install.sh | bash
```

会自动安装可执行入口到 `~/.local/bin/sec`、源码包到 `~/.local/share/sec/sec`、Agent Skill 到 `~/.agents/skills/sec`。可通过 `bash -s --` 透传参数：

```bash
curl -fsSL https://raw.githubusercontent.com/ZreXoc/sec/main/install.sh | bash -s -- --ref v0.1.0 --no-skill
curl -fsSL https://raw.githubusercontent.com/ZreXoc/sec/main/install.sh | bash -s -- --uninstall
```

安装器需要 `python3`。升级和卸载时只处理安装记录中仍匹配的文件；若旧版安装没有记录，请先将旧入口、包和 Skill 移到备份位置。自定义目录时，卸载需沿用安装时的路径和 `XDG_DATA_HOME`。

### PyPI / 包管理器安装

```bash
uv tool install sops-sec
# 或
pipx install sops-sec
```

也可以直接从 Git 安装：`uv tool install git+https://github.com/ZreXoc/sec`。

### Git 克隆 + 软链（本地开发推荐）

```bash
git clone https://github.com/ZreXoc/sec.git
cd sec
./install.sh
```

常用参数：`--copy`、`--bin-dir DIR`、`--skill-dir DIR`、`--ref REF`、`--no-skill`、`--uninstall`。

### Agent Skill

`./install.sh` 默认将 `skills/sec` 软链到 `~/.agents/skills/sec`。按需链接到其他 Agent 目录：

```bash
ln -sfn ~/.agents/skills/sec ~/.claude/skills/sec
ln -sfn ~/.agents/skills/sec ~/.codex/skills/sec
```

## 快速开始

```bash
# 1. 生成 ~/.config/sops/age/keys.txt、.sops.yaml 与初始加密文件
sec init

# 2. 从现有 .env / shell 配置批量导入，或逐条写入
sec import llm .env --dry-run
sec import llm .env
sec set github GH_TOKEN -m "GitHub PAT"
sec set temp TEMP_KEY -e 12h -m "Trial token"

# 3. 查看已配置的分组与键名
sec ls

# 4. 仅注入 github 分组并运行命令
sec run github -- sh -c 'curl -fsSL -H "Authorization: Bearer $GH_TOKEN" https://api.github.com/user'

# 5. 校验文件权限与加解密一致性
sec check
```

## 常见用法

### Agent 与脚本调用

```bash
sec ls
sec run ops -- sh -c 'deploy --token "$DEPLOY_KEY"'
```

命令内引用 `$VAR` 时需放在单引号 `sh -c '...'` 中，让变量在 `sec run` 注入后的子进程内展开。

### 检查注入范围与有效期

```bash
sec explain worker --json       # 键名、来源组、链接路径、状态；不输出值
sec ls --expired                # 已过期
sec ls worker --expires-within 7d  # 仍有效、未来 7 天内到期，含链接继承
sec run --strict worker -- my-agent
sec import --strict ops .env --dry-run
```

全库筛选按原始分组列出，指定组时展开链接。筛选需要解密，不能与 `--no-decrypt` 同用。`run --strict` 在未选中任何键、有空值或过期键时拒绝启动；默认模式仅跳过过期键。`import --strict` 仅接受简单的单行字面量赋值，遇到不支持的语法、空值或缺失的指定键会在写入前报错，不执行 shell 表达式。

### 组合分组与跨组链接（`sec link`）

无需复制同一份密钥值，即可把指定键或整组内容链接到目标分组，源头轮换或过期都会自动同步：

```bash
sec link worker app.SEARCH_API_KEY       # 仅将单个密钥（也可简写 KEY）链接到 worker
sec link worker llm                      # 递归继承另一个分组的所有密钥
sec ls worker                            # 查看链接条目、过期状态与注释
sec run worker -- my-agent               # 运行时自动展开并按需注入
sec link -d worker app.SEARCH_API_KEY    # 移除指定链接（省略 target 清空整组链接）
```

### CLI 封装与 Shell 自动包装

在 `~/.local/bin/<tool>`（`$PATH` 中排在真实命令之前）生成可执行包装脚本。启动时会自动向后遍历 `$PATH` 找到真实二进制，只解出并注入 `<targets>`（同时剥离其余受管密钥），再 `exec` 替换为原进程——交互终端和 IDE、cron 等非交互环境都能生效：

```bash
sec shim codex llm            # 在 ~/.local/bin 中为 codex 封装注入 llm 分组
sec shim                      # 列出已有封装
sec shim -d codex             # 删除封装
```

若只在交互终端使用、不想在磁盘建包装文件，也可以用 `sec hook` 在 `~/.zshrc` / `~/.bashrc` 中生成同名的 shell 内存函数。调用时通过 `whence -p`（zsh）或 `type -P`（bash）定位真实命令，再经 `sec exec` 注入后拉起（当前机器未配置加密库时自动直连原命令）：

```bash
eval "$(sec hook zsh -w codex:llm)"
```

### 临时导出到当前 Shell

在 `~/.zshrc` 或 `~/.bashrc` 中加入一行：

```bash
eval "$(sec hook zsh)"   # 或 eval "$(sec hook bash)"
```

随后可直接在当前终端导入与清除：

```bash
sec use ops
sec clear
```

或者开启一次性子 shell（退出即销毁）：

```bash
sec shell ops
```

### 项目级 `direnv`

在项目 `.envrc` 中写入（参考 [`examples/envrc.example`](examples/envrc.example)）并执行 `direnv allow`：

```bash
eval "$(sec env llm)"
```

### 多机同步

通过 dotfiles 仓库同步 `~/.config/secrets/.sops.yaml` 与 `~/.config/secrets/env.sops.yaml`。将 `~/.config/sops/age/keys.txt` 排除在 Git 之外，并备份至密码管理器。

## 命令一览

| 命令 | 用途 |
| --- | --- |
| `sec init [--force]` | 生成 `age` 密钥对、`.sops.yaml` 与初始加密文件 |
| `sec ls [group] [--json] [--no-decrypt] [--expired \| --expires-within TIME]` | 列出分组、键名与注释（不输出密钥值） |
| `sec explain <targets> [--json]` | 预览实际选择和跳过的键及其来源 |
| `sec set <group> <KEY> [-m "注释"] [-e TIME]` | 新增或轮换密钥、注释与过期时间（`sec ls` 显示 `(11h59min)` / `(expired)`；过期后保留变量但不再注入环境变量） |
| `sec unset <group> <KEY> \| --expired [group] [--dry-run] [-y]` | 删除单个密钥（或 `group.KEY`），或一键清理过期密钥并同步清理空分组与悬空链接 |
| `sec link [<group> [<targets...>]] \| -d <group> [<targets...>]` | 将指定键或整组链接到目标分组（不重复存储密文值） |
| `sec import <group> <file> [--keys K1,K2] [--dry-run] [--overwrite] [--strict]` | 从 `.env` 或 shell 文件批量导入 `KEY=VALUE` |
| `sec edit` | 调用 `$EDITOR` 与 `sops` 直接编辑密文 |
| `sec get -c [--ttl N] <KEY \| group.KEY>` | 复制密钥到剪贴板，可选 `N` 秒后自动清空 |
| `sec run [--strict] <targets> -- <cmd...>` | 按需注入、剥离无关受管密钥并对输出脱敏 |
| `sec exec <targets> -- <cmd...>` | 剥离无关受管密钥后直接 `execvpe` 透传 |
| `sec shim [<tool> <targets> \| -d <tool>]` | 在 `~/.local/bin` 中创建、列出或删除 `$PATH` 包装脚本（自动注入后 `exec` 原命令） |
| `sec env [--export \| --unset] [targets]` | 输出供 `eval "$(...)"` 使用的 `export`/`unset` 语句（裸命令仅限 `direnv` `.envrc`） |
| `sec hook <zsh \| bash> [-w TOOL:TARGETS]` | 输出 shell 包装函数（`sec use`/`sec clear`）、Tab 补全与可选工具包装 |
| `sec use <targets>` | 导出到当前 shell（需启用 `sec hook`） |
| `sec clear [targets]` | 从当前 shell 清除已导出变量（需启用 `sec hook`） |
| `sec shell <targets>` | 开启注入指定密钥的临时子 shell（设置 `SEC_SHELL`） |
| `sec check` | 检查 `0600` 权限、解密状态与键名一致性 |

`<targets>` 支持逗号分隔：`<group>`、`<KEY>`、`<group>.<KEY>` 或 `all`。

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `SEC_FILE` | `~/.config/secrets/env.sops.yaml` | 加密 YAML 存储路径 |
| `SOPS_AGE_KEY_FILE` | `~/.config/sops/age/keys.txt` | `age` 私钥路径 |
| `SOPS_AGE_KEY` | — | 直接传给 `sops` 的内联 `age` 私钥 |
| `XDG_BIN_HOME` | `~/.local/bin` | `install.sh` 与 `sec shim` 默认安装目录 |

## 依赖

- Python 3.8+（仅标准库；从 Git 或 sdist 构建需要 3.9+）
- `sops`（建议 3.13.3 或更新版本）
- `age`（`age-keygen`）
- 可选剪贴板工具（用于 `sec get -c`）：`wl-copy`（`--ttl` 需 `wl-paste`）、`pbcopy`、`xclip` 或 `xsel`
- 可选 `direnv`（用于项目级 `.envrc` 自动加载）

## 安全模型

- 键名全库唯一，`all` 是保留的选择器。`sec clear` 无参数时也会清除本次 Hook 通过 `sec use` 导出、后来从库中删除的键。
- `sec` 写操作使用协作锁；密文副本通过校验后才原子替换原库。直接调用 SOPS 或同步软件不会遵守此锁。批量修改和交互编辑使用 SOPS 的临时明文编辑文件；可将 `TMPDIR` 指向私有内存文件系统。
- 注入子进程前会移除继承的 `SOPS_AGE_KEY`。脱敏按字节匹配原文、标准百分号编码和标准 Base64，短值也会匹配，可能影响正常日志；不能覆盖任意变换或分散在不同输出流中的片段。

- 密文保存于 `~/.config/secrets/env.sops.yaml`，由 `sops` 结合 `~/.config/sops/age/keys.txt`（`0600`）加解密。
- `sec run` 与 `sec exec` 在内存中解密，从子进程环境中移除所有未选中的受管密钥，仅注入本次请求的变量。
- `sec run` 跨读取分块边界扫描 `stdout` 和 `stderr`，将密钥原文、URL 编码与 Base64 形式替换为 `[REDACTED:<KEY>]`。
- 以上机制用于在同一系统用户下缩小暴露面、避免密钥进入 shell 配置、Agent 上下文与日志；若需隔离不可信代码，应配合独立系统账号或沙箱使用。

## 特性对比

| 能力 | `sec` | 原生 `sops` | `direnv` | 密码管理器 CLI |
| --- | --- | --- | --- | --- |
| 本地离线 `age` 加密 | 支持 | 支持 | 不支持 | 视产品而定 |
| 分组 / 单键按需注入 | 支持 | 仅整文件 | 仅按目录 | 需手动维护映射 |
| 剥离环境内无关密钥 | 支持 | 不支持 | 不支持 | 不支持 |
| 输出流自动脱敏 | 支持（`stdout`/`stderr`） | 不支持 | 不支持 | 仅 `op run` |
| 安全列出可用键名 | 仅键名与注释 | 全量解密输出 | — | 需解锁会话 |
| 零第三方 Python 依赖 | 仅 Python 3 标准库 | 单二进制 | 单二进制 | 依赖账号 / 守护进程 |

## 许可证

[MIT](LICENSE)
