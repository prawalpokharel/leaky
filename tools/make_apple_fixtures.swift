// Writes the small Apple-encoded test videos in tests/data/apple.
//
// They are made with AVFoundation, the same writer the iPhone camera and
// QuickTime use, so the test suite holds real Apple encoder output: H.264 and
// HEVC, MOV and MP4, with and without a timed metadata track. Every picture is
// a drawn pattern and every planted detail is invented. Needs a Mac.
//
//     swift tools/make_apple_fixtures.swift tests/data/apple

import AVFoundation
import CoreVideo

let width = 320, height = 240, frameCount = 10, rate: Int32 = 30
let folder = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "tests/data/apple")
try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)

func item(_ identifier: AVMetadataIdentifier, _ text: String) -> AVMutableMetadataItem {
    let entry = AVMutableMetadataItem()
    entry.identifier = identifier
    entry.value = text as NSString
    return entry
}

func drawFrame(_ buffer: CVPixelBuffer, _ number: Int) {
    CVPixelBufferLockBaseAddress(buffer, [])
    let pixels = CVPixelBufferGetBaseAddress(buffer)!.assumingMemoryBound(to: UInt8.self)
    let stride = CVPixelBufferGetBytesPerRow(buffer)
    for row in 0..<height {
        for column in 0..<width {
            let at = row * stride + column * 4
            let inside = abs(column - 40 - number * 20) < 30 && abs(row - 120) < 30       // a square that slides right
            pixels[at] = inside ? 40 : UInt8(column * 255 / width)
            pixels[at + 1] = inside ? 200 : UInt8(row * 255 / height)
            pixels[at + 2] = inside ? 240 : 90
            pixels[at + 3] = 255
        }
    }
    CVPixelBufferUnlockBaseAddress(buffer, [])
}

func tone(seconds: Double) -> CMSampleBuffer {
    let count = Int(44100 * seconds)
    var samples = (0..<count).map { Int16(6000 * sin(Double($0) * 2 * .pi * 330 / 44100)) }
    var format = AudioStreamBasicDescription(
        mSampleRate: 44100, mFormatID: kAudioFormatLinearPCM,
        mFormatFlags: kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked,
        mBytesPerPacket: 2, mFramesPerPacket: 1, mBytesPerFrame: 2, mChannelsPerFrame: 1, mBitsPerChannel: 16, mReserved: 0)
    var description: CMAudioFormatDescription?
    CMAudioFormatDescriptionCreate(allocator: nil, asbd: &format, layoutSize: 0, layout: nil, magicCookieSize: 0,
                                   magicCookie: nil, extensions: nil, formatDescriptionOut: &description)
    var block: CMBlockBuffer?
    CMBlockBufferCreateWithMemoryBlock(allocator: nil, memoryBlock: nil, blockLength: count * 2, blockAllocator: nil,
                                       customBlockSource: nil, offsetToData: 0, dataLength: count * 2, flags: 0,
                                       blockBufferOut: &block)
    CMBlockBufferReplaceDataBytes(with: &samples, blockBuffer: block!, offsetIntoDestination: 0, dataLength: count * 2)
    var sound: CMSampleBuffer?
    CMAudioSampleBufferCreateReadyWithPacketDescriptions(
        allocator: nil, dataBuffer: block!, formatDescription: description!, sampleCount: count,
        presentationTimeStamp: .zero, packetDescriptions: nil, sampleBufferOut: &sound)
    return sound!
}

func wait(for input: AVAssetWriterInput) {
    while !input.isReadyForMoreMediaData { usleep(1000) }
}

func make(name: String, codec: AVVideoCodecType, type: AVFileType, timedTrack: Bool, turned: Bool) -> Bool {
    let url = folder.appendingPathComponent(name)
    try? FileManager.default.removeItem(at: url)
    guard let writer = try? AVAssetWriter(outputURL: url, fileType: type) else { return false }

    let picture = AVAssetWriterInput(mediaType: .video, outputSettings: [
        AVVideoCodecKey: codec, AVVideoWidthKey: width, AVVideoHeightKey: height,
        AVVideoCompressionPropertiesKey: [AVVideoAverageBitRateKey: 160_000],
    ])
    if turned { picture.transform = CGAffineTransform(rotationAngle: .pi / 2) }
    let frames = AVAssetWriterInputPixelBufferAdaptor(assetWriterInput: picture, sourcePixelBufferAttributes: [
        kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
        kCVPixelBufferWidthKey as String: width, kCVPixelBufferHeightKey as String: height,
    ])
    writer.add(picture)

    let sound = AVAssetWriterInput(mediaType: .audio, outputSettings: [
        AVFormatIDKey: kAudioFormatMPEG4AAC, AVSampleRateKey: 44100, AVNumberOfChannelsKey: 1, AVEncoderBitRateKey: 32000,
    ])
    writer.add(sound)

    // What a phone writes about the recording: maker, model, place, time, software.
    // A MOV takes QuickTime's own keys. An MP4 takes the common ones.
    writer.metadata = type == .mov ? [
        item(.quickTimeMetadataMake, "ZQAPPLEMAKE"),
        item(.quickTimeMetadataModel, "ZQAPPLEMODEL 15"),
        item(.quickTimeMetadataLocationISO6709, "+27.7172+085.3240+1400.000/"),
        item(.quickTimeMetadataCreationDate, "2024-03-14T09:26:53+0545"),
        item(.quickTimeMetadataSoftware, "ZQAPPLESOFT 17.4"),
    ] : [
        item(.commonIdentifierMake, "ZQAPPLEMAKE"),
        item(.commonIdentifierModel, "ZQAPPLEMODEL 15"),
        item(.commonIdentifierLocation, "+27.7172+085.3240+1400.000/"),
        item(.commonIdentifierCreationDate, "2024-03-14T09:26:53+0545"),
        item(.commonIdentifierSoftware, "ZQAPPLESOFT 17.4"),
    ]

    // A track that stores the place again for each moment of the recording.
    var places: AVAssetWriterInputMetadataAdaptor?
    if timedTrack {
        let layout: [String: Any] = [
            kCMMetadataFormatDescriptionMetadataSpecificationKey_Identifier as String: "mdta/com.apple.quicktime.location.ISO6709",
            kCMMetadataFormatDescriptionMetadataSpecificationKey_DataType as String:
                kCMMetadataDataType_QuickTimeMetadataLocation_ISO6709 as String,
        ]
        var description: CMFormatDescription?
        CMMetadataFormatDescriptionCreateWithMetadataSpecifications(
            allocator: nil, metadataType: kCMMetadataFormatType_Boxed, metadataSpecifications: [layout] as CFArray,
            formatDescriptionOut: &description)
        let input = AVAssetWriterInput(mediaType: .metadata, outputSettings: nil, sourceFormatHint: description)
        guard writer.canAdd(input) else { return false }
        writer.add(input)
        places = AVAssetWriterInputMetadataAdaptor(assetWriterInput: input)
    }

    guard writer.startWriting() else { return false }
    writer.startSession(atSourceTime: .zero)
    for number in 0..<frameCount {
        wait(for: picture)
        var buffer: CVPixelBuffer?
        CVPixelBufferPoolCreatePixelBuffer(nil, frames.pixelBufferPool!, &buffer)
        drawFrame(buffer!, number)
        frames.append(buffer!, withPresentationTime: CMTime(value: CMTimeValue(number), timescale: rate))
    }
    picture.markAsFinished()
    wait(for: sound)
    sound.append(tone(seconds: Double(frameCount) / Double(rate)))
    sound.markAsFinished()
    if let places = places {
        for step in 0..<2 {
            let place = AVMutableMetadataItem()
            place.identifier = .quickTimeMetadataLocationISO6709
            place.dataType = kCMMetadataDataType_QuickTimeMetadataLocation_ISO6709 as String
            place.value = "+27.717\(step + 5)+085.3240+1400.000/" as NSString
            let start = CMTime(value: CMTimeValue(step * frameCount / 2), timescale: rate)
            let group = AVTimedMetadataGroup(
                items: [place], timeRange: CMTimeRange(start: start, duration: CMTime(value: CMTimeValue(frameCount / 2), timescale: rate)))
            wait(for: places.assetWriterInput)
            places.append(group)
        }
        places.assetWriterInput.markAsFinished()
    }
    let done = DispatchSemaphore(value: 0)
    writer.finishWriting { done.signal() }
    done.wait()
    return writer.status == .completed
}

var failed = false
for (codecName, codec) in [("h264", AVVideoCodecType.h264), ("hevc", AVVideoCodecType.hevc)] {
    for (suffix, type) in [("mov", AVFileType.mov), ("mp4", AVFileType.mp4)] {
        for timedTrack in [false, true] {
            let name = "avf-\(codecName)\(timedTrack ? "-places" : "").\(suffix)"
            let turned = codecName == "hevc" && suffix == "mov"
            let ok = make(name: name, codec: codec, type: type, timedTrack: timedTrack, turned: turned)
            print(ok ? "wrote" : "could not write", name)
            failed = failed || !ok
        }
    }
}
exit(failed ? 1 : 0)
