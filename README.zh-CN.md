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

### Git 克隆 + 软链（本地直接同步修改）

```bash
git clone https://github.com/ZreXoc/sec.git
cd sec
./install.sh
```

常用参数：`--copy`、`--bin-dir DIR`、`--skill-dir DIR`、`--no-skill`、`--uninstall`。

### 包管理器安装

```bash
uv tool install git+https://github.com/ZreXoc/sec
# 或
pipx install git+https://github.com/ZreXoc/sec
```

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
sec set github GH_TOKEN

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

如果希望 shell 启动时跳过拉起 Python（在 zsh 中将耗时降到 `<1 ms`），可以缓存生成的 hook 并在 `sec` 或 `~/.zshrc` 变更时自动刷新：

```zsh
if (( $+commands[sec] )); then
  _sec_hook="${XDG_CACHE_HOME:-$HOME/.cache}/sec/hook.zsh"
  if [[ ! -s "$_sec_hook" || "${commands[sec]:A}" -nt "$_sec_hook" || "$HOME/.zshrc" -nt "$_sec_hook" ]]; then
    mkdir -p "${_sec_hook:h}" && sec hook zsh >| "${_sec_hook}.tmp" && mv -f "${_sec_hook}.tmp" "$_sec_hook"
  fi
  [[ -r "$_sec_hook" ]] && source "$_sec_hook"
  unset _sec_hook
fi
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
| `sec ls [group] [--json] [--no-decrypt]` | 列出分组、键名与注释（不输出密钥值） |
| `sec set <group> <KEY>` | 新增或轮换单个密钥（隐藏输入或从 stdin 读取） |
| `sec unset <group> <KEY>` | 删除单个密钥（自动清理空分组） |
| `sec import <group> <file> [--keys K1,K2] [--dry-run] [--overwrite]` | 从 `.env` 或 shell 文件批量导入 `KEY=VALUE` |
| `sec edit` | 调用 `$EDITOR` 与 `sops` 直接编辑密文 |
| `sec get -c [--ttl N] <KEY \| group.KEY>` | 复制密钥到剪贴板，可选 `N` 秒后自动清空 |
| `sec run <targets> -- <cmd...>` | 按需注入、剥离无关受管密钥并对输出脱敏 |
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

- Python 3.8+（仅标准库）
- `sops`
- `age`（`age-keygen`）
- 可选剪贴板工具（用于 `sec get -c`）：`wl-copy`（`--ttl` 需 `wl-paste`）、`pbcopy`、`xclip` 或 `xsel`
- 可选 `direnv`（用于项目级 `.envrc` 自动加载）

## 安全模型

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
