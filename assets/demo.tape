# From the repository root: vhs assets/demo.tape
Output assets/demo.gif

Require bash
Require python3
Require sops
Require age-keygen

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 18
Set LineHeight 1.14
Set Width 820
Set Height 500
Set Padding 24
Set WindowBar "Colorful"
Set WindowBarSize 30
Set BorderRadius 10
Set TypingSpeed 87ms
Set Framerate 20
Set Theme "Catppuccin Mocha"

Hide
Type@1ms "bash assets/demo-shell.sh run"
Enter
Wait+Line /^[$]$/
Show

Sleep 800ms
Type "sec ls"
Sleep 350ms
Enter
Sleep 2.8s

Type@70ms "sec run "
Sleep 240ms
Type@103ms "demo.TOKEN"
Sleep 320ms
Type ` -- sh -c \`
Sleep 320ms
Enter
Sleep 520ms
Type@73ms `'echo "TOKEN=$TOKEN`
Sleep 300ms
Type@97ms `  OTHER=${OTHER-unset}"'`
Sleep 680ms
Enter
Sleep 4.8s

Hide
Type@1ms "exit"
Enter
