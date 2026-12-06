Output assets/demo.gif

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set Width 920
Set Height 500
Set Padding 24
Set BorderRadius 8
Set TypingSpeed 35ms
Set Framerate 24
Set Theme "Catppuccin Mocha"

Hide
Set TypingSpeed 1ms
Type `unset SOPS_AGE_KEY OPENAI_API_KEY DEEPSEEK_API_KEY DEPLOY_TOKEN && DEMO_DIR=$(mktemp -d) && export SEC_FILE="$DEMO_DIR/env.sops.yaml" SOPS_AGE_KEY_FILE="$DEMO_DIR/keys.txt" PATH="$PWD/bin:$PATH" && sec init >/dev/null 2>&1`
Enter
Type `python3 -c 'import os, pathlib, subprocess; d = pathlib.Path(os.environ["DEMO_DIR"] if "DEMO_DIR" in os.environ else os.path.dirname(os.environ["SEC_FILE"])); seed = d / "seed.sops.yaml"; seed.write_text("llm:\n  # OpenAI API\n  OPENAI_API_KEY: \"sk-example-openai-key\"\n  # DeepSeek API\n  DEEPSEEK_API_KEY: \"sk-example-deepseek-key\"\nops:\n  # Production deploy key\n  DEPLOY_TOKEN: \"tok_live_example_9f8e7d6c5b\"\n"); out = subprocess.check_output(["sops", "--config", str(d / ".sops.yaml"), "--encrypt", str(seed)], text=True); pathlib.Path(os.environ["SEC_FILE"]).write_text(out); os.chmod(os.environ["SEC_FILE"], 0o600); seed.unlink()'`
Enter
Type `eval "$(sec hook bash)" && PS1='\[\e[38;5;75m\]$\[\e[0m\] ' && echo READY_FOR_DEMO`
Enter
Wait+Line /READY_FOR_DEMO/
Type "clear"
Enter
Sleep 400ms
Set TypingSpeed 35ms
Show

Sleep 400ms
Type "sec ls"
Enter
Sleep 1.8s

Type `sec run ops -- sh -c 'echo "token=$DEPLOY_TOKEN (len=${#DEPLOY_TOKEN})"'`
Enter
Sleep 2.2s

Type "sec use ops"
Enter
Sleep 1.2s

Type "sec clear"
Enter
Sleep 1.2s

Type "sec check"
Enter
Sleep 2.5s

Hide
Set TypingSpeed 1ms
Type `rm -rf "$DEMO_DIR"`
Enter
Sleep 300ms
