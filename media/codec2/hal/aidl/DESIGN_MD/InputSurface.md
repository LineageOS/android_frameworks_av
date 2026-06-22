# InputSurface.cpp / InputSurface.h

## 1. System Implementation, Architecture & Behavior

### Configurations
- `ImageConfig`: Configures `AImageReader` creation.
  - `mWidth` & `mHeight`: Image dimensions. Impact: sets buffer sizes.
  - `mFormat`: Pixel format.
  - `mNumBuffers`: Max acquired images. Impact: caps max consumer buffers.
  - `mUsage` & `mDataspace`: Gralloc usage and dataspace.
- `StreamConfig`: Stream control for active buffer feeding.
  - `mMinFps` & `mMaxFps`: Min/max fps. Impact: determines frame repeating/dropping logic in the source.
  - `mCaptureFps` & `mCodedFps`: Base frame rates.
  - `mSuspended`: State flag. Impact: halts buffer submission when true.
  - `mSuspendAtUs` & `mResumeAtUs`: Timestamps for suspending/resuming.
  - `mStopped`: State flag. Impact: permanently halts input.
  - `mStartAtUs` & `mStopAtUs`: Timestamps for start/stop.
  - `mTimeOffsetUs`: Offset applied to input timestamps.
  - `mAdjustedFpsMode` & `mAdjustedGapUs`: For gap adjustment logic.
  - `mPriority`: queue thread priority.
- `WorkStatusConfig`: Tracks current input buffer status.
  - `mLastDoneIndex`, `mLastDoneCount`: Track completion.
  - `mEmptyCount`: Number of buffers currently being emptied by the codec. Impact: limits new submissions to avoid queue overflow.

## Overview
`InputSurface` implements the AIDL `IInputSurface` interface. It provides a control surface for clients (e.g., `MediaCodec`) to configure and request an `ANativeWindow` interface to feed video frames into an encoder.

## Responsibilities & Behavior
- **Surface Provisioning**: `getSurface()` retrieves the raw `ANativeWindow` handle backed by an `AImageReader` initialized in `InputSurfaceSource`.
- **Component Connection**: `connect()` binds this surface to an `IInputSink` (a Codec2 component), returning an `InputSurfaceConnection`.
- **Configuration Management**: Mediates configuration changes:
  - `ImageConfig`: Resolution, format, and usage of the `AImageReader`.
  - `StreamConfig`: Stream control such as minimum/maximum FPS, suspend/resume timings, time offsets.
  - `WorkStatusConfig`: Keeps track of work progress to coordinate buffer limits.

## State Management
- `InputSurface` is largely a stateless configuration wrapper. The real heavy lifting and state machine reside in `InputSurfaceSource`.
- Utilizes `Configurable` (specifically `ConfigurableIntf`) to translate standard Codec2 configuration requests into dynamic updates for `InputSurfaceSource`.

## Guidelines for Updates
- All configuration updates (e.g., `updateStreamConfig`) must safely lock the internal `mLock` since these methods can be called from arbitrary Binder threads asynchronously while the encoder is running.
