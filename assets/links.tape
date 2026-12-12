# From the repository root: vhs assets/links.tape
Output assets/links.gif

Require bash
Require python3
Require sops
Require age-keygen
Require expand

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
Type@1ms "bash assets/demo-shell.sh links"
Enter
Wait+Line /^[$]$/
Show

Sleep 800ms
Type@70ms "sec link "
Type "worker "
Sleep 300ms
Type@103ms "github.GH_TOKEN"
Sleep 520ms
Enter
Sleep 2.2s

Type@67ms "sec ls "
Type "worker"
Sleep 320ms
Enter
Sleep 2.6s

Type@77ms "sec explain worker"
Sleep 350ms
Type " | expand -t "
Type@103ms "12,24,44"
Sleep 560ms
Enter
Sleep 4.8s

Hide
Type@1ms "exit"
Enter
