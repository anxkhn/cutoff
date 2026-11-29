# Cutoff brand

<p>
  <img src="png/mark-128.png" width="64" alt="Cutoff mark">
</p>

## Mark

A bold "C" with a red slash through its opening: the line that gets cut. It reads as "C/",
which also nods to a terminal prompt and a severed connection. It holds up at 16 px.

| File | Use |
|---|---|
| `mark.svg` | App icon, avatar, favicon source |
| `wordmark-dark.svg` | Mark plus name, for dark backgrounds |
| `wordmark-light.svg` | Mark plus name, for light backgrounds |
| `social-preview.svg` / `png/social-preview.png` | GitHub social preview (1280x640) and link cards |
| `favicon.ico` | 16, 32 and 64 px |
| `png/mark-*.png` | Raster sizes from 16 to 1024 px |

All text in the SVGs is converted to outlines, so they render the same without the fonts
installed. Rebuild everything with:

```sh
uv run --with fonttools python docs/brand/build_brand.py --fonts /path/to/fonts
```

## Color

| Name | Hex | Use |
|---|---|---|
| Ink | `#0B0D10` | Backgrounds, the mark tile, text on light |
| Paper | `#F5F5F4` | Text on dark, the "C" |
| Signal | `#E5484D` | The slash, kill and halt states, prompts. Use sparingly |
| Muted | `#8B8D98` | Secondary text |
| Grid | `#16181D` | Hairlines and grids on Ink |

Signal red means "stopped" or "denied". Don't use it for decoration or success states.

## Type

- Inter, weight 650 for the wordmark and headings, 450 for body.
- JetBrains Mono for commands and terminal output.

Both are SIL Open Font License.

## Voice

Plain and specific. Say what happens and how fast: "6 runs halted, 6 keys revoked, closed in
240 ms." No hype words, no emojis, no fear marketing.

## Don'ts

- Don't recolor the slash or put the mark on a red background.
- Don't stretch, rotate or add effects to the mark.
- Don't set the wordmark in another typeface.
