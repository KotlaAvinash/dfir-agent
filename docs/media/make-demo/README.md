# Regenerating the demo video

`docs/media/dfir-demo.mp4` and `dfir-demo.gif` are recorded from `card.html`, `terminal.html` and
`docs/design/console-prototype.html` by driving the installed Microsoft Edge with Playwright.

```powershell
py -3.12 -m venv $env:TEMP\dfir-demo-venv
& $env:TEMP\dfir-demo-venv\Scripts\python.exe -m pip install playwright
& $env:TEMP\dfir-demo-venv\Scripts\python.exe -I docs\media\make-demo\record.py "F:\dfir agent"
```

`record.py` writes the frames and `frames.txt` to a `raw` folder next to itself (gitignored — delete after).
Then, from that `raw` folder:

```powershell
ffmpeg -y -f concat -safe 0 -i frames.txt -vf "setpts=PTS/1.5,fps=30,scale=1440:900:flags=lanczos,format=yuv420p" -c:v libx264 -preset slow -crf 22 -movflags +faststart ..\..\dfir-demo.mp4
ffmpeg -y -i ..\..\dfir-demo.mp4 -vf "fps=10,scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle" ..\..\dfir-demo.gif
```

The terminal scene shows the real `dfir run` output format on an illustrative Windows case; the
console scenes use the design prototype's illustrative data. Re-record against the real console
once it is built.
