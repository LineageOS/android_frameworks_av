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

package com.android.media.benchmark.library;

import android.media.MediaCodec;
import android.media.MediaExtractor;
import android.media.MediaFormat;

import java.io.FileDescriptor;
import java.io.IOException;

public class MediaExtractorImpl extends Extractor {
    private static final String TAG = "MediaExtractorImpl";
    private MediaExtractor mExtractor;

    public MediaExtractorImpl() {
        super();
    }

    @Override
    protected int initExtractor(FileDescriptor fileDescriptor) throws IOException {
        mExtractor = new MediaExtractor();
        mExtractor.setDataSource(fileDescriptor);
        return mExtractor.getTrackCount();
    }

    @Override
    public MediaFormat getFormat(int trackID) {
        return mExtractor.getTrackFormat(trackID);
    }

    @Override
    public int getMaxSampleSize() {
        int size = 0;
        int maxSampleSize = 0;
        while ((size = (int) mExtractor.getSampleSize()) != -1) {
            maxSampleSize = Math.max(maxSampleSize, size);
            mExtractor.advance();
        }
        mExtractor.seekTo(0, MediaExtractor.SEEK_TO_CLOSEST_SYNC);
        return maxSampleSize;
    }

    @Override
    public int getFrameSample() {
        int sampleSize = mExtractor.readSampleData(mFrameBuffer, 0);
        if (sampleSize < 0) {
            mBufferInfo.flags = MediaCodec.BUFFER_FLAG_END_OF_STREAM;
            mBufferInfo.size = 0;
        } else {
            mBufferInfo.size = sampleSize;
            mBufferInfo.offset = 0;
            mBufferInfo.flags = mExtractor.getSampleFlags();
            mBufferInfo.presentationTimeUs = mExtractor.getSampleTime();
            mExtractor.advance();
        }
        return sampleSize;
    }

    @Override
    protected void doSelectTrack(int trackId) {
        mExtractor.selectTrack(trackId);
    }

    @Override
    public void unselectExtractorTrack(int trackId) {
        mExtractor.unselectTrack(trackId);
    }

    @Override
    protected void releaseExtractor() {
        if (mExtractor != null) {
            mExtractor.release();
        }
    }
}
