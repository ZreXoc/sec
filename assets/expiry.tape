# From the repository root: vhs assets/expiry.tape
Output assets/expiry.gif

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
Type@1ms "bash assets/demo-shell.sh expiry"
Enter
Wait+Line /^[$]$/
Show

Sleep 800ms
Type@70ms "sec ls "
Sleep 180ms
Type "--expired"
Sleep 400ms
Enter
Sleep 2.4s

Type@63ms "sec ls "
Type "--expires-within "
Sleep 250ms
Type@107ms "7d"
Sleep 440ms
Enter
Sleep 2.6s

Type@73ms "sec unset "
Sleep 200ms
Type "--expired "
Sleep 350ms
Type@103ms "--dry-run"
Sleep 640ms
Enter
Sleep 4.8s

Hide
Type@1ms "exit"
Enter
