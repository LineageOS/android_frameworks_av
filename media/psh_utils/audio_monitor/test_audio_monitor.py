#!/usr/bin/env python3
"""
test_audio_monitor.py - Unit & Integration Test Suite for audio_monitor.py.

Covers:
1. Formatting & Translation helpers (Usages, ContentTypes, Sources, Flags, Formats, Devices).
2. Data Models (AudioObject, AudioThread, AudioClientSummary).
3. Central State Container (AudioMonitorState, Port Unification, Liveness, Pruning).
4. Subsystem Parsers (MediaMetrics, AudioFlinger, AudioService, AAudio, BluetoothManager, Logcat).
5. Output & Reporting (print_session_summary, ConsoleDisplay).
"""

import math
import os
import re
import tempfile
import time
import unittest
import unittest.mock

from audio_monitor import (
    AAudioServiceWorker,
    AudioClientSummary,
    AudioFlingerWorker,
    AudioMonitorState,
    AudioObject,
    AudioServiceWorker,
    AudioThread,
    BluetoothManagerWorker,
    ConsoleDisplay,
    LogcatWorker,
    MediaMetricsWorker,
    format_content_type,
    format_devices,
    format_flags,
    format_format,
    format_source,
    format_usage,
    print_session_summary,
)


class TestFormattingHelpers(unittest.TestCase):
    """Tests for system enum and bitmask translation functions."""

    def test_format_usage(self):
        self.assertEqual(format_usage(1), "MEDIA")
        self.assertEqual(format_usage("1"), "MEDIA")
        self.assertEqual(format_usage("0x1"), "MEDIA")
        self.assertEqual(format_usage("USAGE_MEDIA"), "MEDIA")
        self.assertEqual(format_usage("AUDIO_USAGE_GAME"), "GAME")
        self.assertEqual(format_usage(14), "GAME")
        self.assertEqual(format_usage(999), "USAGE_999")
        self.assertEqual(format_usage(None), "UNKNOWN")

    def test_format_content_type(self):
        self.assertEqual(format_content_type(1), "SPEECH")
        self.assertEqual(format_content_type(2), "MUSIC")
        self.assertEqual(format_content_type("CONTENT_TYPE_MUSIC"), "MUSIC")
        self.assertEqual(format_content_type("AUDIO_CONTENT_TYPE_MOVIE"), "MOVIE")
        self.assertEqual(format_content_type(99), "CT_99")
        self.assertEqual(format_content_type(None), "UNKNOWN")

    def test_format_source(self):
        self.assertEqual(format_source(1), "MIC")
        self.assertEqual(format_source("AUDIO_SOURCE_MIC"), "MIC")
        self.assertEqual(format_source("SOURCE_CAMCORDER"), "CAMCORDER")
        self.assertEqual(format_source(6), "VOICE_RECOGNITION")
        self.assertEqual(format_source(1999), "ECHO_REFERENCE")
        self.assertEqual(format_source(None), "DEFAULT")

    def test_format_flags_output(self):
        self.assertEqual(format_flags(0x1), "DIRECT")
        self.assertEqual(format_flags(0x4), "FAST")
        self.assertEqual(format_flags(0x6), "PRIMARY|FAST")
        self.assertEqual(format_flags("0x10000"), "SPATIALIZER")
        self.assertEqual(format_flags("0x6 (PRIMARY|FAST)"), "PRIMARY|FAST")
        self.assertEqual(format_flags(0), "0x0")
        self.assertEqual(format_flags(None), "0x0")

    def test_format_flags_input(self):
        self.assertEqual(format_flags(0x1, is_input=True), "FAST")
        self.assertEqual(format_flags(0x2, is_input=True), "HW_HOTWORD")
        self.assertEqual(format_flags(0x3, is_input=True), "FAST|HW_HOTWORD")

    def test_format_format(self):
        self.assertEqual(format_format(0x1), "PCM_16_BIT")
        self.assertEqual(format_format("0x1"), "PCM_16_BIT")
        self.assertEqual(format_format(0x5), "PCM_FLOAT")
        self.assertEqual(format_format(0x04000000), "AAC")
        self.assertEqual(format_format("0x1 (AUDIO_FORMAT_PCM_16_BIT)"), "PCM_16_BIT")
        self.assertEqual(format_format("AUDIO_FORMAT_PCM_32_BIT"), "PCM_32_BIT")
        self.assertEqual(format_format(None), "DEFAULT")

    def test_format_devices_out(self):
        self.assertEqual(format_devices(0x2), "SPEAKER")
        self.assertEqual(format_devices("0x2"), "SPEAKER")
        self.assertEqual(format_devices(0x80), "BLUETOOTH_A2DP")
        self.assertEqual(format_devices("0x82"), "SPEAKER|BLUETOOTH_A2DP")
        self.assertEqual(format_devices("0x2 (AUDIO_DEVICE_OUT_SPEAKER)"), "SPEAKER")
        self.assertEqual(format_devices(0), "NONE")
        self.assertEqual(format_devices(None), "NONE")

    def test_format_devices_in(self):
        # Bitmasked input devices (0x80000000 | device_mask)
        builtin_mic = 0x80000000 | 0x4
        sco_headset = 0x80000000 | 0x8
        self.assertEqual(format_devices(builtin_mic), "IN_BUILTIN_MIC")
        self.assertEqual(format_devices(sco_headset), "IN_BLUETOOTH_SCO_HEADSET")


class TestDataModels(unittest.TestCase):
    """Tests for AudioObject, AudioThread, and AudioClientSummary models."""

    def test_audio_object_lifecycle(self):
        obj = AudioObject("audio.track.78", "AudioTrack", "78")
        self.assertEqual(obj.key, "audio.track.78")
        self.assertEqual(obj.obj_type, "AudioTrack")
        self.assertEqual(obj.obj_id, "78")
        self.assertTrue(obj.is_alive)

        obj.add_history("server.ctor", "sampleRate=48000")
        self.assertEqual(len(obj.history), 1)
        self.assertEqual(obj.history[0]["event"], "server.ctor")

        # Frame rate calculation (deterministic with mock time)
        t0 = 1000.0
        obj.last_frame_calc_time = t0
        obj.server_framecount = 0
        with unittest.mock.patch("time.time", return_value=t0 + 1.0):
            obj.update_framecount(48000)
        self.assertEqual(obj.server_framecount, 48000)
        self.assertAlmostEqual(obj.frame_rate, 48000.0, delta=10.0)

        # Test negative frame delta resets rate to 0.0
        with unittest.mock.patch("time.time", return_value=t0 + 2.0):
            obj.update_framecount(1000)
        self.assertEqual(obj.server_framecount, 1000)
        self.assertEqual(obj.frame_rate, 0.0)

        # Test frame rate decays to 0.0 after 2.0s without advance
        with unittest.mock.patch("time.time", return_value=t0 + 5.0):
            obj.update_framecount(1000)
        self.assertEqual(obj.frame_rate, 0.0)

    def test_audio_thread_frames(self):
        th = AudioThread(io_handle=13, tid=1671, name="AudioOut_D", thread_type="MIXER")
        self.assertEqual(th.io_handle, 13)
        self.assertEqual(th.name, "AudioOut_D")
        self.assertTrue(th.standby)

        t0 = 1000.0
        th.last_frame_time = t0
        th.frames_written = 0
        with unittest.mock.patch("time.time", return_value=t0 + 1.0):
            th.update_frames(48000)
        self.assertEqual(th.frames_written, 48000)
        self.assertAlmostEqual(th.frame_rate, 48000.0, delta=10.0)

        # Test negative delta resets rate
        with unittest.mock.patch("time.time", return_value=t0 + 2.0):
            th.update_frames(1000)
        self.assertEqual(th.frames_written, 1000)
        self.assertEqual(th.frame_rate, 0.0)

        # Test frame rate decays to 0.0 after 2.0s without advance
        with unittest.mock.patch("time.time", return_value=t0 + 5.0):
            th.update_frames(1000)
        self.assertEqual(th.frame_rate, 0.0)

    def test_client_summary_unique_counts(self):
        client = AudioClientSummary(pid=1824, uid=1000)
        client.package_name = "android.uid.system"

        # Record multiple events for the same track key
        client.track_keys.add("audio.track.78")
        client.track_keys.add("audio.track.78")
        client.events_count += 5

        # Record a separate track key
        client.track_keys.add("audio.track.79")
        client.events_count += 3

        # Record records and streams
        client.record_keys.add("audio.record.12")
        client.stream_keys.add("audio.stream.42")

        self.assertEqual(client.tracks_count, 2)
        self.assertEqual(client.records_count, 1)
        self.assertEqual(client.streams_count, 1)
        self.assertEqual(client.events_count, 8)


class TestAudioMonitorState(unittest.TestCase):
    """Tests for central state container and port-based object unification."""

    def setUp(self):
        self.state = AudioMonitorState()

    def test_port_unification_across_sources(self):
        # Step 1: MediaMetrics creates object audio.track.78 with port_id=75
        obj1 = self.state.get_or_create_object("audio.track.78", "AudioTrack", "78", port_id=75)
        self.assertEqual(obj1.key, "audio.track.78")
        self.assertEqual(obj1.port_id, 75)
        self.assertEqual(self.state.port_to_key[75], "audio.track.78")

        # Step 2: AudioFlinger accesses track #1 with port_id=75
        obj2 = self.state.get_or_create_object("audio.track.1", "AudioTrack", "1", port_id=75)

        # Both must return the EXACT same unified object
        self.assertIs(obj1, obj2)
        self.assertEqual(obj2.key, "audio.track.78")

    def test_find_object(self):
        obj = self.state.get_or_create_object("audio.track.50", "AudioTrack", "50", port_id=30)
        obj.piid = 207
        obj.session_id = 433

        self.assertIs(self.state.find_object(key="audio.track.50"), obj)
        self.assertIs(self.state.find_object(port_id=30), obj)
        self.assertIs(self.state.find_object(piid=207), obj)
        self.assertIs(self.state.find_object(session_id=433), obj)
        self.assertIsNone(self.state.find_object(port_id=999))

    def test_prune_dead_objects(self):
        obj = self.state.get_or_create_object("audio.track.10", "AudioTrack", "10")
        self.assertIn("audio.track.10", self.state.objects)
        self.assertIn("audio.track.10", self.state.historical_objects)

        obj.is_alive = False
        obj.state = "CLOSED"
        self.state.prune_dead_objects()

        # Pruned from active objects but preserved in history
        self.assertNotIn("audio.track.10", self.state.objects)
        self.assertIn("audio.track.10", self.state.historical_objects)

    def test_event_monotonic_sequencing(self):
        self.state.add_event("SYSTEM", "Test", "Msg 1", "INFO")
        self.state.add_event("LOGCAT", "AudioTrack", "Msg 2", "SUCCESS")

        events = list(self.state.event_log)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].seq_id, 1)
        self.assertEqual(events[1].seq_id, 2)
        self.assertEqual(events[1].category, "LOGCAT")


class TestSubsystemParsers(unittest.TestCase):
    """Tests for dumpsys and logcat parsing logic."""

    def setUp(self):
        self.state = AudioMonitorState()

    def test_mediametrics_worker_parsing(self):
        worker = MediaMetricsWorker(self.state)
        prop_re = re.compile(r"([a-zA-Z0-9_\#\.\-]+)=([^,()]+|\([^)]*\))")

        # 3-tuple client string
        key = "audio.track.78"
        ts = "03-04 12:00:00.000"
        client_str = "com.miHoYo.GenshinImpact, 8112, 10357"
        props_str = (
            "channelCount=2, contentType=2, event#=start, flags=0x8, "
            "internalTrackId=75, sampleRate=44100, usage=1"
        )
        worker._process_metric_item(key, ts, client_str, props_str, prop_re)

        obj = self.state.find_object(port_id=75)
        self.assertIsNotNone(obj)
        self.assertEqual(obj.package_name, "com.miHoYo.GenshinImpact")
        self.assertEqual(obj.pid, 8112)
        self.assertEqual(obj.uid, 10357)
        self.assertEqual(obj.usage, "MEDIA")
        self.assertEqual(obj.content_type, "MUSIC")
        self.assertEqual(obj.flags, "DEEP_BUFFER")
        self.assertEqual(obj.sample_rate, 44100)
        self.assertEqual(obj.state, "STARTED")

        # Client summary check
        client = self.state.clients[(8112, 10357)]
        self.assertEqual(client.tracks_count, 1)
        self.assertIn("MEDIA", client.usages)

        # 2-tuple client string: (package_name, uid)
        key2 = "audio.track.79"
        ts2 = "03-04 12:00:01.000"
        client_str2 = "com.example.music, 10123"
        props_str2 = (
            "channelCount=2, contentType=2, event#=start, flags=0x8, "
            "internalTrackId=76, sampleRate=44100, usage=1"
        )
        worker._process_metric_item(key2, ts2, client_str2, props_str2, prop_re)
        obj2 = self.state.find_object(port_id=76)
        self.assertIsNotNone(obj2)
        self.assertEqual(obj2.package_name, "com.example.music")
        self.assertEqual(obj2.uid, 10123)

    def test_audioflinger_worker_parsing(self):
        header = (
            "    Type Id Active Client Session Port Id S Flags Format Chn mask"
            " SRate ST Usg CT G db L dB R dB VS dB PortVol dB PortMuted Server FrmCnt"
        )
        row = (
            "     mix  1    yes 8112/10357    433      75 A   0x4    0x5"
            "        3 48000  3   1  2 -24.0  0.0  0.0   0.0       0.0     false       00013DF4"
        )
        flinger_dump = f"""
Master volume: 1.000000
Master mute: off
Patch 3: thread 0xb4000078 first device type 0x80

Output thread 0xb4000078, name AudioOut_D, tid 1671, type 0 (MIXER):
  I/O handle: 13
  Standby: no
  Sample rate: 48000 Hz
  HAL format: 0x5 (PCM_FLOAT)
  Channel count: 2
  Output devices: 0x2 (AUDIO_DEVICE_OUT_SPEAKER)
  AudioStreamOut: 0xb4000079 flags 0x6 (PRIMARY|FAST)
  Frames written: 15297600
  Bluetooth latency modes are enabled
  Supported latency modes: FREE, LOW
  Current latency modes: LOW

  1 Tracks of which 1 are active
{header}
{row}

Spatializer thread 0xb4000090, name AudioOut_15, tid 1890, type 7 (SPATIALIZER):
  I/O handle: 18
  Standby: no
  Sample rate: 48000 Hz
  HAL format: 0x1 (PCM_16_BIT)
  Channel count: 2
  Output devices: 0x80 (AUDIO_DEVICE_OUT_BLUETOOTH_A2DP)
  Frames written: 8420100
  Supported latency modes: FREE, LOW, DYNAMIC_SPATIAL_AUDIO_SOFTWARE
  Current latency modes: DYNAMIC_SPATIAL_AUDIO_SOFTWARE
  0 Tracks
"""
        worker = AudioFlingerWorker(self.state)
        worker._parse_audio_flinger(flinger_dump)

        # Thread 13 checks
        th13 = self.state.threads.get(13)
        self.assertIsNotNone(th13)
        self.assertEqual(th13.name, "AudioOut_D")
        self.assertFalse(th13.standby)
        self.assertEqual(th13.devices, "SPEAKER")
        self.assertEqual(th13.patch_id, "Patch 3")
        self.assertEqual(th13.bt_current_mode, "LOW")
        self.assertIn("LOW", th13.bt_supported_modes)
        self.assertEqual(th13.frames_written, 15297600)

        # Thread 18 checks (Spatializer)
        th18 = self.state.threads.get(18)
        self.assertIsNotNone(th18)
        self.assertEqual(th18.thread_type, "SPATIALIZER")
        self.assertEqual(th18.bt_current_mode, "DYNAMIC_SPATIAL_AUDIO_SOFTWARE")

        # Track 75 checks
        obj = self.state.find_object(port_id=75)
        self.assertIsNotNone(obj)
        self.assertEqual(obj.pid, 8112)
        self.assertEqual(obj.uid, 10357)
        self.assertEqual(obj.state, "ACTIVE")
        self.assertEqual(obj.gain_db, -24.0)
        self.assertFalse(obj.is_muted)
        self.assertEqual(obj.server_framecount_hex, "00013DF4")
        self.assertEqual(obj.server_framecount, 81396)

    def test_audioflinger_record_track_parsing(self):
        rec_header = (
            "    Active Id Client Session Port Id S Flags Format Chn mask"
            " SRate Source Server FrmCnt FrmRdy Sil Latency"
        )
        rec_row = (
            "       yes 12 2105/10120    45      42 A   0x1    0x1"
            "       10 16000      1       0004E200      0   0      20"
        )
        flinger_record_dump = f"""
Input thread 0xb4000060, name AudioIn_1F, tid 1720, type 2 (RECORD):
  I/O handle: 15
  Standby: no
  Sample rate: 16000 Hz
  HAL format: 0x1 (PCM_16_BIT)
  Channel count: 1
  Input device: 0x80000004 (AUDIO_DEVICE_IN_BUILTIN_MIC)
  Frames read: 320000

  1 Record Tracks of which 1 are active
{rec_header}
{rec_row}
"""
        worker = AudioFlingerWorker(self.state)
        worker._parse_audio_flinger(flinger_record_dump)

        obj = self.state.find_object(port_id=42)
        self.assertIsNotNone(obj)
        self.assertEqual(obj.obj_type, "AudioRecord")
        self.assertEqual(obj.pid, 2105)
        self.assertEqual(obj.uid, 10120)
        self.assertEqual(obj.state, "ACTIVE")
        self.assertEqual(obj.source, "MIC")
        self.assertEqual(obj.sample_rate, 16000)
        self.assertEqual(obj.flags, "FAST")
        self.assertEqual(obj.server_framecount, 320000)

    def test_audioservice_worker_parsing(self):
        player_line = (
            "  AudioPlaybackConfiguration piid:207 deviceId:2 type:1 u/pid:10357/8112 "
            "state:started attr:AudioAttributes: usage=1 content=2 flags=0x0 "
            "tags= bundle=null sessionId:433 mutedState:none"
        )
        focus_line = (
            "  08-21 14:00:00.500 requestAudioFocus() from uid/pid 10357/8112 "
            "AA=USAGE_MEDIA/CONTENT_TYPE_MUSIC clientId=android.media.AudioManager@123 "
            "callingPack=com.miHoYo.GenshinImpact"
        )
        audio_dumpsys = f"""
players:
{player_line}
current piid to portId map:
  piid:207 -> portId:75
### Playback activity
  08-21 14:00:01.000 new player piid:207 uid/pid:10357/8112
  08-21 14:00:02.000 player piid:207 event:muted updated source:opControlAudio
focus commands as seen by MediaFocusControl
{focus_line}
"""
        # Pre-seed track object
        self.state.get_or_create_object("audio.track.78", "AudioTrack", "78", port_id=75)

        worker = AudioServiceWorker(self.state)
        worker._parse_audio_dumpsys(audio_dumpsys)

        obj = self.state.find_object(port_id=75)
        self.assertIsNotNone(obj)
        self.assertEqual(obj.piid, 207)
        self.assertTrue(obj.is_muted)
        self.assertEqual(obj.mute_source, "opControlAudio")
        self.assertEqual(self.state.current_focus_owner, "com.miHoYo.GenshinImpact")

    def test_aaudio_service_worker_parsing(self):
        aaudio_dump = """
AAudio Service Streams:
  Handle   UID  Port Run State   Format Burst  Chan  Mask   Cap  HW Format  HW Chan  HW Rate
0x123456  1000    55 yes     5      0x1   192     2   0x3   192        0x1        2    48000
"""
        worker = AAudioServiceWorker(self.state)
        worker._parse_aaudio_dump(aaudio_dump)

        obj = self.state.find_object(port_id=55)
        self.assertIsNotNone(obj)
        self.assertEqual(obj.obj_type, "AudioStream")
        self.assertEqual(obj.uid, 1000)
        self.assertEqual(obj.state, "STARTED")
        self.assertEqual(obj.sample_rate, 48000)
        self.assertEqual(obj.channel_count, 2)
        self.assertTrue(obj.is_active)

    def test_bluetooth_manager_worker_parsing(self):
        bt_dump = """
Bluetooth Status
  mActiveDevice: 11:22:33:44:55:66
  mA2dpOffloadEnabled: true
BTAudio Audio Playback State Events:
  08-21 14:05:00.000: Non-active -> Active, state=PLAYING
"""
        worker = BluetoothManagerWorker(self.state)
        worker._parse_bt_dump(bt_dump)

        self.assertEqual(self.state.bt_active_device, "11:22:33:44:55:66")
        self.assertTrue(self.state.bt_a2dp_offload)
        self.assertEqual(self.state.bt_playback_state, "PLAYING")

    def test_logcat_worker_parsing(self):
        worker = LogcatWorker(self.state)
        line = "08-21 14:10:00.123  1824  1890 I AudioTrack: setLatencyMode(LOW_LATENCY)"
        worker._process_log_line(line)

        events = list(self.state.event_log)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].category, "LOGCAT")
        self.assertEqual(events[0].tag, "AudioTrack")
        self.assertEqual(events[0].level, "HIGHLIGHT")


class TestSessionSummaryReporting(unittest.TestCase):
    """Tests for session summary generation and file export."""

    def test_summary_report_and_file_export(self):
        state = AudioMonitorState(serial="localhost:38219")
        state.start_time = time.time() - 65.0

        # Seed Client
        client = state.get_or_create_client(8112, 10357, "com.miHoYo.GenshinImpact")
        client.track_keys.add("audio.track.78")
        client.usages.add("MEDIA")
        client.flags.add("DEEP_BUFFER")

        # Seed Object with NaN gain
        obj = state.get_or_create_object("audio.track.78", "AudioTrack", "78", port_id=75)
        obj.pid = 8112
        obj.uid = 10357
        obj.package_name = "com.miHoYo.GenshinImpact"
        obj.usage = "MEDIA"
        obj.gain_db = float("nan")
        obj.server_framecount = 105741240
        obj.server_framecount_hex = "064D7BB8"
        obj.add_history("server.ctor", "internalTrackId=75")
        obj.add_history("start", "state=STATE_ACTIVE")

        # Seed Thread
        th = state.get_or_create_thread(13)
        th.name = "AudioOut_D"
        th.devices = "SPEAKER"
        th.bt_current_mode = "LOW"
        th.bt_supported_modes = ["FREE", "LOW"]

        with tempfile.NamedTemporaryFile(mode="r", delete=False) as tf:
            out_path = tf.name

        try:
            print_session_summary(state, output_file=out_path)
            self.assertTrue(os.path.exists(out_path))
            with open(out_path, "r", encoding="utf-8") as f:
                content = f.read()

            self.assertIn("AUDIO MONITOR SESSION SUMMARY REPORT", content)
            self.assertIn("localhost:38219", content)
            self.assertIn("com.miHoYo.GenshinImpact", content)
            self.assertIn("8112/10357", content)
            self.assertIn("Trk:1", content)
            self.assertIn("MEDIA", content)
            self.assertIn("-infdB", content)
            self.assertIn("105,741,240", content)
            self.assertIn("AudioOut_D", content)
            self.assertIn("Mode=LOW", content)
        finally:
            if os.path.exists(out_path):
                os.remove(out_path)


if __name__ == "__main__":
    unittest.main()
