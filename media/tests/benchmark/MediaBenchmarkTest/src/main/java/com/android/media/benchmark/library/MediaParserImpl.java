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
import android.media.MediaFormat;
import android.media.MediaParser;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.FileDescriptor;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

public class MediaParserImpl extends Extractor implements MediaParser.OutputConsumer {
    private static final String TAG = "MediaParserImpl";
    private MediaParser mParser;
    private InputReaderAdapter mInputReader;
    private List<MediaFormat> mTrackFormats = new ArrayList<>();
    private int mSelectedTrackIndex = -1;
    private boolean mTracksFound = false;
    private boolean mSampleReceived = false;
    private int mSampleBytesRead = 0;
    private long mDurationUsFromSeekMap = -1;
    private byte[] mSkipBuffer = new byte[65536];
    private byte[] mScratchBuffer = null;
    private final byte[] mTrailingBytesBuffer = new byte[65536];
    private int mTrailingBytesLength = 0;

    private static class InputReaderAdapter implements MediaParser.SeekableInputReader {
        private final FileDescriptor mFd;
        private long mPosition = 0;

        InputReaderAdapter(FileDescriptor fd) {
            mFd = fd;
        }

        @Override
        public int read(@NonNull byte[] buffer, int offset, int readLength) throws IOException {
            try {
                long current = Os.lseek(mFd, mPosition, OsConstants.SEEK_SET);
                int read = Os.read(mFd, ByteBuffer.wrap(buffer, offset, readLength));
                if (read == 0) {
                    return -1;
                }
                if (read > 0) {
                    mPosition += read;
                }
                return read;
            } catch (Exception e) {
                throw new IOException("Failed to read from FD", e);
            }
        }

        @Override
        public long getPosition() {
            return mPosition;
        }

        @Override
        public long getLength() {
            try {
                return Os.fstat(mFd).st_size;
            } catch (Exception e) {
                return -1;
            }
        }

        @Override
        public void seekToPosition(long position) {
            mPosition = position;
        }
    }

    public MediaParserImpl() {
        super();
    }

    @Override
    protected int initExtractor(FileDescriptor fileDescriptor) throws IOException {
        mParser = MediaParser.create(this);
        mInputReader = new InputReaderAdapter(fileDescriptor);
        while (!mTracksFound) {
            if (!mParser.advance(mInputReader)) {
                break; // EOS
            }
        }
        return mTrackFormats.size();
    }

    @Override
    public MediaFormat getFormat(int trackID) {
        if (trackID >= 0 && trackID < mTrackFormats.size()) {
            return mTrackFormats.get(trackID);
        }
        return null;
    }

    @Override
    public int getMaxSampleSize() {
        // We don't have random access to sample sizes, but we return standard max buffer size
        return MAX_BUF_SIZE;
    }

    @Override
    public int getFrameSample() {
        mSampleReceived = false;
        if (mTrailingBytesLength > 0) {
            mFrameBuffer.position(0);
            mFrameBuffer.put(mTrailingBytesBuffer, 0, mTrailingBytesLength);
            mSampleBytesRead = mTrailingBytesLength;
            mTrailingBytesLength = 0;
        } else {
            mSampleBytesRead = 0;
        }
        mFrameBuffer.position(mSampleBytesRead);
        mFrameBuffer.limit(mFrameBuffer.capacity());

        try {
            while (!mSampleReceived) {
                if (!mParser.advance(mInputReader)) {
                    mBufferInfo.flags = MediaCodec.BUFFER_FLAG_END_OF_STREAM;
                    mBufferInfo.size = 0;
                    return -1; // EOS
                }
            }
        } catch (IOException e) {
            Log.e(TAG, "Failed to advance parser", e);
            return -1;
        }

        mFrameBuffer.position(0);
        return mBufferInfo.size;
    }

    @Override
    protected void doSelectTrack(int trackId) {
        mSelectedTrackIndex = trackId;
        if (mParser != null) {
            mParser.release();
        }
        mParser = MediaParser.create(this);
        mInputReader.seekToPosition(0);
        mSampleBytesRead = 0;
    }

    @Override
    public void unselectExtractorTrack(int trackId) {
        if (mSelectedTrackIndex == trackId) {
            mSelectedTrackIndex = -1;
        }
    }

    @Override
    protected void releaseExtractor() {
        if (mParser != null) {
            mParser.release();
        }
        mTrackFormats.clear();
    }

    // MediaParser.OutputConsumer

    @Override
    public void onSeekMapFound(@NonNull MediaParser.SeekMap seekMap) {
        mDurationUsFromSeekMap = seekMap.getDurationMicros();
        if (mDurationUsFromSeekMap != MediaParser.SeekMap.UNKNOWN_DURATION) {
            for (MediaFormat format : mTrackFormats) {
                if (format != null && !format.containsKey(MediaFormat.KEY_DURATION)) {
                    format.setLong(MediaFormat.KEY_DURATION, mDurationUsFromSeekMap);
                    Log.d(TAG, "Populated duration from SeekMap: " + mDurationUsFromSeekMap);
                }
            }
        }
    }

    @Override
    public void onTrackCountFound(int numberOfTracks) {
        mTracksFound = true;
    }

    @Override
    public void onTrackDataFound(int trackIndex, @NonNull MediaParser.TrackData trackData) {
        Log.d(TAG, "onTrackDataFound: index=" + trackIndex + ", format=" + trackData.mediaFormat);
        MediaFormat format = trackData.mediaFormat;
        if (mDurationUsFromSeekMap != MediaParser.SeekMap.UNKNOWN_DURATION) {
            if (!format.containsKey(MediaFormat.KEY_DURATION)) {
                format.setLong(MediaFormat.KEY_DURATION, mDurationUsFromSeekMap);
                Log.d(TAG, "Populated duration from SeekMap in onTrackDataFound: "
                        + mDurationUsFromSeekMap);
            }
        }
        while (mTrackFormats.size() <= trackIndex) {
            mTrackFormats.add(null);
        }
        mTrackFormats.set(trackIndex, format);
    }

    private void skipData(MediaParser.InputReader inputReader, int length) throws IOException {
        int remaining = length;
        while (remaining > 0) {
            int toRead = Math.min(remaining, mSkipBuffer.length);
            int read = inputReader.read(mSkipBuffer, 0, toRead);
            if (read <= 0) {
                break; // EOF or error
            }
            remaining -= read;
        }
    }

    @Override
    public void onSampleDataFound(int trackIndex, @NonNull MediaParser.InputReader inputReader)
            throws IOException {
        int toRead = (int) inputReader.getLength();
        if (toRead < 0) toRead = 4096;

        if (trackIndex == mSelectedTrackIndex) {
            if (mSampleBytesRead + toRead <= mFrameBuffer.capacity()) {
                if (mFrameBuffer.hasArray()) {
                    // Optimization: Read directly into mFrameBuffer's backing array
                    int read = inputReader.read(mFrameBuffer.array(),
                            mFrameBuffer.arrayOffset() + mSampleBytesRead, toRead);
                    if (read > 0) {
                        mSampleBytesRead += read;
                    }
                } else {
                    // Fallback if mFrameBuffer doesn't have a backing array (direct buffer)
                    if (mScratchBuffer == null || mScratchBuffer.length < toRead) {
                        mScratchBuffer = new byte[Math.max(toRead, 65536)];
                    }
                    int read = inputReader.read(mScratchBuffer, 0, toRead);
                    if (read > 0) {
                        mFrameBuffer.position(mSampleBytesRead);
                        mFrameBuffer.put(mScratchBuffer, 0, read);
                        mSampleBytesRead += read;
                    }
                }
            } else {
                Log.e(TAG, "Sample buffer overflowed!");
                skipData(inputReader, toRead);
            }
        } else {
            // Consume data for unselected tracks without allocation
            skipData(inputReader, toRead);
        }
    }

    @Override
    public void onSampleCompleted(
            int trackIndex,
            long timeMicros,
            int flags,
            int size,
            int offset,
            @Nullable MediaCodec.CryptoInfo cryptoInfo) {
        if (trackIndex == mSelectedTrackIndex) {
            mBufferInfo.set(0, size, timeMicros, flags);
            mSampleReceived = true;

            if (offset > 0) {
                if (offset > mTrailingBytesBuffer.length) {
                    Log.e(TAG, "Trailing bytes exceed pre-allocated buffer size: " + offset);
                    mTrailingBytesLength = 0;
                } else {
                    mFrameBuffer.position(size);
                    mFrameBuffer.get(mTrailingBytesBuffer, 0, offset);
                    mTrailingBytesLength = offset;
                }
            } else {
                mTrailingBytesLength = 0;
            }
        }
    }
}
