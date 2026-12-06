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

package android.hardware;

/** @hide */
parcelable TorchStatus {
    /**
     * The app-visible id of the camera device
     */
    @utf8InCpp String cameraId;

    /**
     * Its current status, one of the ICameraService::STATUS_* fields
     */
    int status;

    /**
     * The id of the device owning the camera. For virtual cameras, this is the id of the virtual
     * device owning the camera. For real cameras, this is the default device id, i.e.,
     * kDefaultDeviceId.
     */
    int deviceId;
}