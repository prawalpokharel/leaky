# Apple-written test files

Small files written by Apple's own encoders, so the tests cover what an
iPhone or a Mac really produces. Every picture is a drawn pattern and every
planted detail (maker, model, place, time) is invented.

- `avf-*.mov`, `avf-*.mp4`: written with AVFoundation by
  `tools/make_apple_fixtures.swift`. H.264 and HEVC, MOV and MP4. The
  `-places` files also have a timed metadata track that stores a location
  for each moment of the recording.
- `sips-alpha.heic`: a 96 × 64 drawn pattern with transparency, converted
  from PNG with `sips -s format heic`.

To make the videos again on a Mac:

    swift tools/make_apple_fixtures.swift tests/data/apple
