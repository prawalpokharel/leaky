# leaky

**Every photo you share carries a hidden note about you. `leaky` reads it out loud, then deletes it.**

```bash
pipx install git+https://github.com/prawalpokharel/leaky
```

```bash
leaky photo.jpg
```

![leaky reading a photo's hidden location, date and device, then cleaning it to a score of 0](docs/demo.gif)

It runs entirely on your computer. It never connects to the internet, and it never changes your original unless you ask it to.

**What it is for, and what it is not for.** `leaky` removes the metadata that cameras, phones and apps write into a file: location, dates, device, names, previews, extra tracks. It is not a defence against data that someone deliberately hides inside the picture, sound or codec data itself (steganography, or numbers crafted to carry a message). [The table below](#what-clean-guarantees) says, per file type, which parts are copied without being looked inside.

---

## What it shows you

```text
  leaky   photo.jpg
  JPEG photo · 640 × 480 · 103 KB

  LEAK SCORE  ████████████████████░░░░░░░░░░  67/100 HIGH
  Anyone you send this file to can read where you were standing, when you
  were there, what you shot it with and what apps you use.

  ▌ WHERE YOU WERE
    Coordinates    41.89020° N, 12.49220° E
                   About 1.6 km west of the centre of Rome, Italy
    Also recorded  48 m above sea level, camera pointing south-west
    The device recorded its own accuracy as within 5 m.

    (a small map of the region, with ◉ where the photo was taken)

  ▌ WHEN
    Taken  Friday 14 August 2026 at 6:42 pm (UTC+02:00)

  ▌ WHAT YOU SHOT IT WITH
    Camera or phone  Apple iPhone 15 Pro
    Lens             iPhone 15 Pro back triple camera 6.765mm f/1.78
    Settings         f/1.78 · 1/120 s · ISO 64 · 6.765 mm

  ▌ SOFTWARE
    Made or edited with  17.5.1

  Remove all of this:  leaky clean photo.jpg
```

That score is 45 for the GPS location, 10 for the date, 8 for the device and 4 for the software (see [the leak score](#the-leak-score)). The sample photo is generated, and its details are invented.

This is what you send every time you share an original photo file: where you were to within a few metres, the exact minute, the phone you carry, and sometimes your name, your camera's serial number, and a small preview picture that can still show the photo as it was **before you cropped it**.

`leaky` is for checking and cleaning **your own photos before you share them**.

## The three commands

| You type | What happens |
|---|---|
| `leaky photo.jpg` | Shows everything hidden inside one photo, in plain English, with a leak score from 0 to 100. |
| `leaky clean photo.jpg` | Saves a cleaned copy next to it called `photo-clean.jpg`. Your original is not touched. |
| `leaky scan ~/Pictures` | Counts what a whole folder gives away: how many photos carry GPS, how many different places. It prints totals only, no private details. |

Tip: you can drag a photo from Finder or Explorer into the terminal window to paste its path.

### More options

```text
leaky photo.jpg --save-preview out.jpg   save the hidden preview picture so you can look at it
leaky photo.jpg --json                   print the findings as JSON
leaky photo.jpg --no-map                 skip the map

leaky clean photo.jpg -o safe.jpg        choose the name of the cleaned copy
leaky clean photo.jpg --keep date        remove everything except the date taken
leaky clean photo.jpg --keep author      keep the photographer and copyright lines
leaky clean photo.jpg --keep camera      keep the camera and lens model
leaky clean photo.jpg --in-place         replace the original (no copy is kept)
leaky clean photo.jpg -o x.jpg --overwrite   allow replacing a file that already exists
leaky clean photo.heic --to jpg          decode the picture and save a brand-new, clean JPEG
leaky clean my-folder                    cleaned copies of a whole folder, saved in my-folder-clean
                                         (my-folder-clean-2 if that already exists)

leaky scan folder --details              list every file with its score (still no coordinates)
leaky scan folder --places               list the towns the photos were taken near
```

Location can never be kept. That is the point.

## What `clean` guarantees

`leaky clean` does not hunt for known tags and delete them. It works from an **allow-list**: only the parts of a file that are needed to show the picture or play the video are copied, each one is checked first, and everything else is left out, whether `leaky` recognises it or not.

Then it opens the new file and reads it again. If anything is left it deletes the copy and tells you. A file scores 0 only when cleaning it would not change a single byte.

**The one limit that applies to every format:** `leaky` never decodes the compressed picture, sound or video data itself, so anything stored *inside* that compressed data, including bytes added after its real end, is copied as it is.

| File type | What the cleaned copy contains | Copied without being looked inside |
|---|---|---|
| **JPEG** | The picture's one frame header and its scans, only those quantisation and Huffman tables that a scan uses, a freshly written JFIF header and Adobe colour marker, a rewritten colour profile, and a new 1-field rotation block if the photo is rotated. Nothing else, and nothing after the end marker. A second frame header or a repeated scan is refused. | The compressed scan data, byte for byte, including any bytes between its real end and the end marker. The numbers in the tables a scan uses. |
| **PNG** | The header, the compressed picture cut at its real end, the palette entries that pixels use, transparency only where the picture type uses it, the gamma, colour-point, sRGB, bit-depth, pixel-size and colour-code settings when their values are in range, animation frames when the animation is consistent, and a rewritten colour profile under the fixed name "ICC profile". Background colour, HDR mastering values, histograms, text, time and unknown chunks are left out. | The pixel values. In an animation, the whole palette and the frame timings. |
| **WebP** | A rebuilt 10-byte header, one picture that really decodes (with its transparency layer if that decodes too), or the animation frames, and a rewritten colour profile. | The compressed picture, byte for byte, including any bytes after its real end. An uncompressed transparency layer. |
| **HEIC, HEIF, AVIF** | Only files in a narrow, fully checked layout are cleaned: one picture index in which every entry, link and setting is on leaky's list, parses to its last byte, holds plausible values and is used by the main picture. HEVC decoder settings are parsed to their last bit and must agree with each other. Unknown or unused settings and blocks at any depth, labels, typed-in titles, encoder notes stored beside the picture, the EXIF and XMP contents, unused space and everything after the last block are zeros. | The coded picture data, byte for byte. AV1 decoder settings (up to 512 bytes). |
| **TIFF** | A new file with only the pixels, the layout tags, the resolution and a rewritten colour profile. Rotation is applied to the pixels. Pages are rewritten one at a time. A TIFF with JPEG compression inside becomes larger. A TIFF that cannot be stored at its full colour depth (16-bit colour) is refused. | The pixel values (decoded and stored again without loss). |
| **MP4, MOV** | Only the picture and sound tracks, and only when every table that describes them parses exactly and agrees with the others. Subtitle, text, chapter, timecode, data and hint tracks are left out together with their samples. Headers are rewritten: clocks zeroed, speed, volume and track counter set to their standard values, and a display matrix is accepted only if it is a plain rotation or mirror. H.264 and HEVC decoder settings are parsed to their last bit. Notes an encoder leaves beside HEVC decoder settings (x265 writes its version and options there) are left out, and their room becomes unused space. Tags, user data, labels, encoder names, stored paths, bit-rate hints, unknown blocks at any depth, unused space and everything after the last block are zeros. | Every picture and sound sample, byte for byte, at the same place in the file. That includes notes an encoder writes inside its own samples (x264, for example, stores its version and settings in the first frame). Sound samples are not inspected at all. The timing and size tables. ProRes, AV1 and ALAC decoder settings. |

**HEIC, AVIF, MP4 and MOV fail closed.** If any part of such a file does not parse exactly, or uses a layout that is not on leaky's list, `leaky` does not write a cleaned copy and does not give the file a score. The report says `CANNOT BE CHECKED`, and `scan` counts the file as unreadable, never as clean.

For videos there are two more checks before any sample is copied. Every byte of the media data must belong to exactly one track or be zero (loose bytes are tolerated, and left out, only when every kept sample has a frame leaky can check). And every H.264, HEVC, AV1, ProRes and Motion JPEG sample must start and end the way its format requires. Together these catch tables that point at the wrong place, for example at a subtitle's text.

**How this is tested, and what the test does not show.** `tests/fuzzing.py` takes four small planted test files (HEIC, AVIF, MOV, MP4) and changes them the way a careless or hostile writer would: it inserts, duplicates, swaps, resizes, renames and truncates blocks, with and without correcting the offsets around them, and writes marker text over the numbers inside blocks. In the last run, of 80,000 changed files 21,838 could still be cleaned, and none of the 21,838 cleaned copies held a planted string or the marker text. That run covers block structure and settings only. It never plants anything inside the compressed picture or sound data or inside JPEG, PNG, WebP or TIFF files, and it says nothing about numbers crafted to pass the checks.

**The rewritten colour profile** keeps the numbers that define the colours. Its description and copyright line are replaced with fixed text unless they are one of the standard public values (for example "sRGB IEC61966-2.1"). Its creation date, device maker and model, creator, ID, screen-calibration and measurement tags, private tags and spare room are zeroed. A block that claims to be a colour profile but does not parse as one is dropped.

Two things are kept on purpose because they change how the picture looks: the rotation flag (so the photo is not sideways) and the colour profile (so the colours are not off).

### When leaky refuses a photo: `--to jpg`

```text
leaky clean photo.heic --to jpg
```

This decodes the pixels and writes a brand-new JPEG, which then goes through the JPEG cleaner above. Nothing from the old file's structure is carried over. The cost is one more round of JPEG compression, and HDR, depth and motion extras are lost. HEIC decoding needs the `pillow-heif` add-on (`pipx inject leaky pillow-heif`). On a Mac without it, leaky uses the system's own `sips` converter. It works for any photo type, not for videos.

Expect this for some phone photos. Portrait, HDR and motion photos use extra items that are not on leaky's list yet, and leaky was built and tested on generated files and on HEICs written by macOS, not on a large set of phone originals.

### What `clean` does not guarantee

- **Anything visible in the picture**: a street sign, a house number, a reflection, a face.
- **Anything inside the compressed picture, sound or video data.** Some encoders write their name and settings there, some cameras write a timecode there, and a deliberately hidden message (steganography) would also survive. The last column of the table above lists these parts per file type.
- **Numbers that the picture or video needs are checked for range and consistency, not for hidden meaning.** Timing tables, sample sizes, durations, palette colours, quantisation tables and colour-profile lookup tables are all numbers that a decoder needs, and leaky copies them. Someone who sets out to hide a message can encode it in such numbers, a few bytes or a few kilobytes at a time, in a way that still passes every check. leaky does not try to detect that.
- **Videos whose media data holds bytes that belong to no track** are refused when they also have a sound track leaky cannot check (uncompressed or Dolby sound).
- **Videos whose decoder settings hold more than settings** are refused. Some MPEG-4 Part 2 encoders write their name there, and such a file needs a fresh export.
- **Videos stored in fragments** (the streaming layout some apps and screen recorders write) are refused. There is no `--to` route for videos: export a fresh copy from a video app and check that copy.
- **Video formats outside the list** (H.264, HEVC, AV1, ProRes, MPEG-4 and Motion JPEG picture; AAC, ALAC, PCM, AC-3 and AMR sound) are refused. Opus sound and VP9 picture are the common cases.
- **Damaged or cut-off files** are reported as damaged, never as clean, and are not cleaned.
- **Camera raw files** (DNG and similar) can be read but not cleaned.
- **Extras stored after the picture are lost.** On some phones that is where a depth map, an HDR gain map or the video half of a motion photo is kept, so the cleaned copy is a plain still photo.
- **The file's name and its dates on disk** are not part of the file's contents. Rename the copy if the name says something.
- **Other copies of the file.** `--in-place` replaces one name. If the same file has a second name on the disk (a hard link), leaky warns you and that copy is not cleaned. If the computer loses power mid-run, a half-written hidden `.leaky-…` file can be left in the output folder. leaky deletes those the next time it writes there.

## What it reads

EXIF, GPS, XMP and IPTC data, PNG text chunks, JPEG comments, colour-profile text, data hidden after the end of the picture, the QuickTime tags phones write into videos, and the first line of text, subtitle and data tracks that ride along with a video, from JPEG, PNG, WebP, HEIC/HEIF, AVIF, TIFF, MP4 and MOV files. DNG and other TIFF-based camera raw files can be read.

### The leak score

| Found in the file | Points |
|---|---|
| Exact GPS location | 45 |
| Place names only (a city or venue typed in, no coordinates) | 20 |
| Names, email, phone, copyright line | 15 |
| People named in the photo (face tags) | +10 |
| Serial numbers and unique IDs | 15 |
| Date and time | 10 |
| Camera or phone model | 8 |
| Hidden preview picture | 5 |
| Preview that does not match the photo | +3 |
| Software | 4 |
| Anything else | 3 |

The total is capped at 100. 0 is clean, under 30 is low, 30 to 59 is medium, 60 and up is high. The numbers are a judgement about how directly each thing points at a person, not a standard.

## Do apps not remove this for you?

Some do, some of the time. Check the date and the confidence column before relying on any row. Platforms change this without notice, and for most of them there is no official statement at all.

Even when an app strips the file other people download, **the app itself usually receives your original first**.

| App and how you send | What the other person gets | Source | Confidence |
|---|---|---|---|
| iPhone and iPad, sharing from Photos | **May be readable.** Apple says that when photos and videos with location metadata are shared, the people you share them with "may be able to access the location metadata", and that you can share photos without it (Options on the share screen). | [Apple Personal Safety guide](https://support.apple.com/guide/personal-safety/manage-location-metadata-in-photos-ips0d7a5df82/web) | Official. The page does not name the apps it applies to and does not say whether the option starts on or off. |
| Email attachments | **Kept**. The file arrives unaltered. | [Kaspersky, 2016](https://www.kaspersky.com/blog/exif-privacy/13356/) | Secondary and old. Nothing Gmail-specific found. |
| Dropbox, Google Drive file sharing | **Kept**. The original file is passed through. | [IPTC test, 2019](https://iptc.org/standards/photo-metadata/social-media-sites-photo-metadata-test-results-2019/) | Secondary, 2019. |
| Flickr | **Kept**. Flickr stores EXIF and links to it by default. You can hide it in settings. | [Flickr privacy help](https://www.flickr.com/help/privacy) | Official. |
| Google Photos shared albums, links and partner sharing | Unknown. Google's help page covers location in shared photos, but it does not document a per-link control, and partner sharing has its own exception. Read it for your case. | [Google Photos help](https://support.google.com/photos/answer/6153599?hl=en) | Could not verify what the shared file contains. |
| WhatsApp, sent as a photo | Stripped (and compressed) | [Amnesty Citizen Evidence Lab, 2020](https://citizenevidence.org/2020/04/20/sending-encrypted-photos-while-preserving-metadata/) | Secondary, 2020. |
| WhatsApp, sent as a document | **Kept** | same | Secondary, 2020. |
| WhatsApp HD photos | Unknown | none | Could not verify. |
| Telegram, sent as a photo or as a file | Unknown | none | Could not verify. The only public item found is a user's feature suggestion on Telegram's tracker, with no reply from Telegram. |
| Signal, sent as a photo | Stripped | [EFF Surveillance Self-Defense](https://ssd.eff.org/module/attending-protest) | Secondary. |
| Signal, sent as a file or from desktop | Unknown | none | Could not verify. The only public item found is one forum user's untested claim. |
| Slack | **Partly**. Slack told TechCrunch it had begun stripping photo metadata, including GPS coordinates. TechCrunch's own test still found the device make and model. | [TechCrunch, May 2020](https://techcrunch.com/2020/05/11/slack-strips-location-data/) | Company statement reported by the press. The article does not say when the change started. |
| Discord | **Partly**. Discord said in 2018 it strips "some data (EXIF geocoding data mostly)". | [quoted on a forum](https://community.redact.dev/t/does-discord-remove-metadata-from-images/130) | Secondary quote of a 2018 statement. |
| Mastodon | Stripped. The server removes every profile except the colour profile. | [Mastodon source code](https://raw.githubusercontent.com/mastodon/mastodon/main/app/models/media_attachment.rb) | Verified in the source code. |
| X (Twitter) | Stripped from the downloadable file | [IPTC test, 2019](https://iptc.org/standards/photo-metadata/social-media-sites-photo-metadata-test-results-2019/) | Secondary, 2019. |
| Instagram | Stripped from the public file | [Kaspersky, 2016](https://www.kaspersky.com/blog/exif-privacy/13356/) | Secondary and old. |
| Facebook | **Partly**. A few rights fields were kept. Kaspersky reports Facebook keeps the data in its own records. | [IPTC test, 2019](https://iptc.org/standards/photo-metadata/social-media-sites-photo-metadata-test-results-2019/) | Secondary, 2019. |
| eBay, Craigslist | Stripped in one 2016 test. Recent blogs claim the opposite with no evidence. | [Kaspersky, 2016](https://www.kaspersky.com/blog/exif-privacy/13356/) | Secondary, old and contested. |
| Messenger, iCloud shared albums, Reddit, Imgur, Snapchat, TikTok, LinkedIn, Facebook Marketplace, Bluesky | Unknown | none | **Could not verify.** These are widely said to strip metadata, but no official statement or named test could be found and opened. |

This table was checked on 4 December 2026 and corrected on 9 December 2026. Most of the evidence that exists is from 2016 to 2020. Treat "stripped" as "reported to strip at that time".

The safe habit is simple: **do not rely on the app. Clean the file first.** Then check the result yourself with `leaky`.

## Other limits

- The nearest-town table has cities and districts of 15,000 people or more, so in remote places the nearest name can be far away. The coordinates shown are always the exact ones in the file.
- `leaky clean` never replaces a file that already exists unless you add `--overwrite`, and never replaces your original unless you add `--in-place`.

## Privacy

- No network use at all. There is no telemetry, no update check and no online lookup. The town names and the map come from two small data files inside the package. The test suite blocks the network and fails if `leaky` tries to use it.
- `leaky scan` prints totals only. Coordinates, names and serial numbers are never printed by `scan`, even with `--details` or `--places`.

## Never used a terminal?

A terminal is a window where you type commands. You only need to do this setup once.

**On a Mac**

1. Press `Cmd` + `Space`, type `Terminal`, press `Return`.
2. Type `python3 --version` and press `Return`. If the Mac offers to install "command line developer tools", click Install and wait for it to finish.
3. Paste each of these lines, pressing `Return` after each:

```bash
python3 -m pip install --user pipx
```

```bash
python3 -m pipx ensurepath
```

4. Close the Terminal window and open a new one, then paste:

```bash
pipx install https://github.com/prawalpokharel/leaky/archive/refs/heads/master.zip
```

5. Type `leaky ` (with a space after it), drag a photo from Finder into the window, and press `Return`.

**On Windows**

1. Install Python from [python.org/downloads](https://www.python.org/downloads/). On the first screen of the installer, tick "Add python.exe to PATH".
2. Open the Start menu, type `PowerShell`, press `Enter`.
3. Paste each of these lines, pressing `Enter` after each:

```bash
py -m pip install --user pipx
```

```bash
py -m pipx ensurepath
```

4. Close PowerShell and open it again, then paste the `pipx install` line from step 4 above.
5. Type `leaky ` and drag a photo into the window, then press `Enter`.

To remove it later: `pipx uninstall leaky`.

## Install from source

```bash
git clone https://github.com/prawalpokharel/leaky
```

```bash
pipx install ./leaky
```

It needs Python 3.9 or newer. If you do not have `pipx`, see [pipx.pypa.io](https://pipx.pypa.io/stable/installation/).

## Development

```bash
pip install -e ".[dev]"
```

```bash
pytest
```

One test runs that fuzzer for 400 rounds per file and fails if any cleaned copy holds a planted string. For a longer run: `python tests/fuzzing.py 20000`. `tests/test_hostile.py` holds hand-made hostile files: stale offsets, text over a rotation matrix, a second decoder-settings block, a second JPEG frame header, 3,000 nested blocks and so on. `tests/test_apple.py` cleans videos written by Apple's own encoder (H.264 and HEVC, MOV and MP4, with and without a timed location track) and a HEIC with transparency made by `sips`. Those files are in `tests/data/apple`, and `tools/make_apple_fixtures.swift` makes the videos again on a Mac.

The tests build their own small images and videos with invented metadata planted in every supported format (see `tests/fixtures.py`). They never read your photo library. To get a folder of sample files to try the tool on:

```bash
python tests/fixtures.py examples
```

`tools/build_data.py` rebuilds the bundled data files.

## Credits and licences

- Code: MIT, see [LICENSE](LICENSE).
- City names and positions: [GeoNames](https://www.geonames.org), licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- Land outline for the map: derived from the NOAA GLOBE elevation dataset (public domain) through the [global-land-mask](https://github.com/toddkarin/global-land-mask) package.
