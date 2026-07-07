/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <gtest/gtest.h>
#include <utils/Errors.h>
#include <ui/GraphicBuffer.h>
#include <sys/mman.h>
#include <gui/BufferQueue.h>
#include <gui/Surface.h>
#include <system/window.h>
#include <tuple>
#include <unistd.h>

#include "../api2/HeicCompositeStream.h"
#include "../common/CameraDeviceBase.h"

namespace android {
namespace camera3 {

// Minimal mock of CameraDeviceBase to satisfy HeicCompositeStream constructor.
class MockCameraDevice : public CameraDeviceBase {
public:
    MockCameraDevice() : mId("0") {
        // Populate metadata to indicate HEIC is supported
        uint8_t heicSupport = ANDROID_HEIC_INFO_SUPPORTED_TRUE;
        mMetadata.update(ANDROID_HEIC_INFO_SUPPORTED, &heicSupport, 1);
        uint8_t maxAppSegments = 1;
        mMetadata.update(ANDROID_HEIC_INFO_MAX_JPEG_APP_SEGMENTS_COUNT, &maxAppSegments, 1);
    }

    ~MockCameraDevice() override = default;

    // FrameProducer implementation
    const CameraMetadata& info() const override { return mMetadata; }
    const std::string& getId() const override { return mId; }
    status_t waitForNextFrame(nsecs_t) override { return OK; }
    status_t getNextResult(CaptureResult*) override { return OK; }

    // CameraDeviceBase implementation
    const CameraMetadata& infoPhysical(const std::string&) const override { return mMetadata; }
    IPCTransport getTransportType() const override { return IPCTransport::INVALID; }
    metadata_vendor_id_t getVendorTagId() const override { return VENDOR_SECTION_START; }
    status_t initialize(sp<CameraProviderManager>, const std::string&) override { return OK; }
    status_t disconnect() override { return OK; }
    status_t dump(int, const Vector<String16>&) override { return OK; }
    status_t startWatchingTags(const std::string&) override { return OK; }
    status_t stopWatchingTags() override { return OK; }
    status_t dumpWatchedEventsToVector(std::vector<std::string>&) override { return OK; }

    status_t capture(CameraMetadata&, int64_t*) override { return OK; }
    status_t captureList(const List<const PhysicalCameraSettingsList>&,
                         const std::list<SurfaceMap>&,
                         int64_t*) override { return OK; }
    status_t setStreamingRequest(const CameraMetadata&, int64_t*) override { return OK; }
    status_t setStreamingRequestList(const List<const PhysicalCameraSettingsList>&,
                                     const std::list<SurfaceMap>&,
                                     int64_t*) override { return OK; }
    status_t clearStreamingRequest(int64_t*) override { return OK; }
    status_t waitUntilRequestReceived(int32_t, nsecs_t) override { return OK; }

    status_t createStream(sp<Surface>, uint32_t, uint32_t, int,
            android_dataspace, camera_stream_rotation_t, int*,
            const std::string&, const std::unordered_set<int32_t>&,
            std::vector<int>*, int, bool, int, uint64_t, int64_t, int64_t,
            int, int, int32_t, bool) override { return OK; }

    status_t createStream(const std::vector<SurfaceHolder>&, bool,
            uint32_t, uint32_t, int, android_dataspace,
            camera_stream_rotation_t, int*, const std::string&,
            const std::unordered_set<int32_t>&, std::vector<int>*,
            int, bool, int, uint64_t, int64_t, int64_t, int, int32_t, bool) override { return OK; }

    status_t createInputStream(uint32_t, uint32_t, int32_t, bool, int32_t*) override { return OK; }
    status_t getStreamInfo(int, StreamInfo*) override { return OK; }
    status_t setStreamTransform(int, int) override { return OK; }
    status_t deleteStream(int) override { return OK; }

    status_t beginConfigure() override { return OK; }
    status_t getSharedStreamIds(const android::camera3::OutputStreamInfo&,
                                std::vector<int>&) override { return OK; }
    status_t addSharedSurfaces(int, const std::vector<android::camera3::OutputStreamInfo>&,
                               const std::vector<SurfaceHolder>&,
                               std::vector<int>*) override { return OK; }
    status_t removeSharedSurfaces(int, const std::vector<size_t>&) override { return OK; }
    sp<camera2::FrameProcessorBase> getSharedFrameProcessor() override { return nullptr; }
    status_t setSharedStreamingRequest(const PhysicalCameraSettingsList&, const SurfaceMap&,
                                       int32_t*, int64_t*) override { return OK; }
    status_t clearSharedStreamingRequest(int, int64_t* = nullptr) override { return OK; }
    status_t setSharedCaptureRequest(const PhysicalCameraSettingsList&, const SurfaceMap&,
                                     int32_t*, int64_t*) override { return OK; }
    status_t startStreaming(const int32_t, const SurfaceMap&,
                            int32_t*, int64_t*) override { return OK; }
    int32_t getCaptureResultFMQSize() override { return 0; }

    status_t configureStreams(const CameraMetadata&, int) override { return OK; }
    void getOfflineStreamIds(std::vector<int>*) override {}
    status_t getInputSurface(sp<Surface>*) override { return OK; }
    status_t createDefaultRequest(camera_request_template_t,
                                  CameraMetadata*) override { return OK; }
    status_t waitUntilDrained() override { return OK; }
    ssize_t getJpegBufferSize(const CameraMetadata&, uint32_t,
                              uint32_t) const override { return 0; }
    status_t setNotifyCallback(wp<NotificationListener>) override { return OK; }
    bool willNotify3A() override { return false; }
    status_t triggerAutofocus(uint32_t) override { return OK; }
    status_t triggerCancelAutofocus(uint32_t) override { return OK; }
    status_t triggerPrecaptureMetering(uint32_t) override { return OK; }
    status_t flush(int64_t*) override { return OK; }
    status_t prepare(int) override { return OK; }
    status_t tearDown(int) override { return OK; }
    status_t addBufferListenerForStream(
            int, wp<camera3::Camera3StreamBufferListener>) override { return OK; }
    status_t prepare(int, int) override { return OK; }
    status_t setConsumerSurfaces(int, const std::vector<SurfaceHolder>&,
                                 std::vector<int>*) override { return OK; }

    status_t updateStream(int, const std::vector<SurfaceHolder>&,
                          const std::vector<android::camera3::OutputStreamInfo>&,
                          const std::vector<size_t>&, bool,
                          KeyedVector<sp<Surface>, size_t>*, int64_t*) override { return OK; }
    status_t updateInternalStream(int, size_t, KeyedVector<sp<Surface>, size_t>*,
                                  int64_t*) override { return OK; }
    status_t dropStreamBuffers(bool, int) override { return OK; }
    nsecs_t getExpectedInFlightDuration() override { return 0; }
    status_t switchToOffline(const std::vector<int32_t>&,
                             sp<CameraOfflineSessionBase>*) override { return OK; }

    status_t setRotateAndCropAutoBehavior(
            camera_metadata_enum_android_scaler_rotate_and_crop_t, bool) override { return OK; }
    status_t setAutoframingAutoBehavior(
            camera_metadata_enum_android_control_autoframing_t) override { return OK; }
    bool supportsCameraMute() override { return false; }
    status_t setCameraMute(bool) override { return OK; }
    bool supportsZoomOverride() override { return false; }
    status_t setZoomOverride(int32_t) override { return OK; }
    status_t setCameraServiceWatchdog(bool) override { return OK; }
    wp<camera3::StatusTracker> getStatusTracker() override { return nullptr; }
    bool hasDeviceError() override { return false; }

    status_t injectCamera(const std::string&, sp<CameraProviderManager>) override { return OK; }
    status_t stopInjection() override { return OK; }
    status_t injectSessionParams(const CameraMetadata&) override { return OK; }
    int32_t getErrorState() override { return 0; }
    int32_t getNightModeIndicator() override { return 0; }
    int32_t getAeMode() override { return 0; }

private:
    CameraMetadata mMetadata;
    std::string mId;
};

TEST(HeicCompositeStreamTest, BufferSizeValidation) {
    sp<MockCameraDevice> mockDevice = new MockCameraDevice();

    // We can pass nullptr for ICameraDeviceCallbacks since it's stored as a weak pointer
    // and not dereferenced in the constructor.
    sp<HeicCompositeStream> stream = new HeicCompositeStream(mockDevice, nullptr);

    // Manually set the expected buffer size (normally set during stream configuration)
    size_t testMaxBufferSize = 1024; // 1 KB
    stream->mMaxHeicBufferSize = testMaxBufferSize;

    // Create CpuConsumer and Surface
    auto [cpuConsumer, surface] = CpuConsumer::create(1);

    // Configure Surface to allocate 256x1 BLOB buffers
    native_window_api_connect(surface.get(), NATIVE_WINDOW_API_CPU);
    native_window_set_buffers_dimensions(surface.get(), 256, 1);
    native_window_set_buffers_format(surface.get(), HAL_PIXEL_FORMAT_BLOB);
    native_window_set_usage(surface.get(),
            GRALLOC_USAGE_SW_READ_OFTEN | GRALLOC_USAGE_SW_WRITE_OFTEN);

    // Dequeue a buffer
    ANativeWindow* window = surface.get();
    ANativeWindowBuffer* anb;
    int fenceFd;
    ASSERT_EQ(OK, window->dequeueBuffer(window, &anb, &fenceFd));

    // Set up the InputFrame
    HeicCompositeStream::InputFrame inputFrame;
    inputFrame.anb = anb;
    inputFrame.fenceFd = fenceFd;
    inputFrame.currentSurface = surface;

    // Create a dummy file descriptor with some data to simulate the muxer output
    int memfd = memfd_create("test_heic", 0);
    const char* dummyData = "dummy heic data";
    write(memfd, dummyData, strlen(dummyData));
    inputFrame.fileFd = memfd;

    // Initialize muxer to avoid nullptr dereference in processCompletedInputFrame
    int dummyMuxerFd = memfd_create("dummy_muxer", 0);
    sp<MediaMuxer> muxer = MediaMuxer::create(dummyMuxerFd, MediaMuxer::OUTPUT_FORMAT_HEIF);
    inputFrame.muxer = muxer;

    // Call the private method directly (enabled by FRIEND_TEST)
    status_t res = stream->processCompletedInputFrame(1 /*frameNumber*/, inputFrame);

    // Assertions:
    // - If the fix is present: It must detect 256 < 1024 and return BAD_VALUE.
    // - If the fix is missing: It will attempt to write at offset (1024 - sizeof(CameraBlob))
    //   which is out of bounds for the 256-byte buffer, causing a crash or ASAN violation.
    EXPECT_EQ(res, BAD_VALUE);

    close(memfd);
}

} // namespace camera3
} // namespace android
