#!/usr/bin/env python3
"""
audio_monitor.py - Advanced Android Audio Activity & Bluetooth Latency Monitor via ADB.

Real-time audio subsystem monitor across Android platform components:
1. Streaming Logcat: AudioTrack, AudioRecord, AudioFlinger, AAudio, BT HAL (with 2s lookback).
2. dumpsys media.metrics: audio.track.<N>, audio.record.<N>, audio.thread.<N>,
   audio.stream.<N>, audio.mmap.<N>.
3. dumpsys media.audio_flinger: Threads, Tracks, decimal Server FrameCount,
   BT Latency Modes, Patches.
4. dumpsys audio: PlaybackActivityMonitor, Muting Sources, Focus Commands, Volume, BT Device Conn.
5. dumpsys aaudioservice / media.aaudio: AAudio & MMAP Streams, Endpoints, XRuns.
6. dumpsys bluetooth_manager: A2DP Service, Codec Configs, AVRCP Playback Events.

Curses Display Layout:
- Top Left Panel: Active Audio Objects (Tracks/Records/Streams) with AudioAttributes,
  Gain, Mute State, Decimal Server Framecount.
- Top Right Panel: Active AudioFlinger Threads with Written Frames, Stats,
  Bluetooth Latency Mode (Selected & Allowed).
- Bottom Panel: Rolling Event Log with color-coded chronological events.

Gracefully exits on Ctrl-C and prints a detailed client <PID, UID> activity summary report.
"""

import argparse
import collections
import curses
import curses.ascii
import datetime
import math
import os
import re
import signal
import subprocess
import sys
import threading
import time

# -----------------------------------------------------------------------------
# CONSTANTS & DICTIONARIES FOR AUDIO SYSTEM TRANSLATION
# -----------------------------------------------------------------------------
# Enum mappings derived from Android native audio headers and frameworks:
# - system/media/audio/include/system/audio.h
# - system/media/audio/include/system/audio-hal-enums.h
# - frameworks/base/media/java/android/media/AudioAttributes.java

# UI Layout & Refresh Constants
MIN_TERMINAL_HEIGHT = 12
MIN_TERMINAL_WIDTH = 40
TOP_PANEL_HEIGHT_RATIO = 0.52
UI_REFRESH_INTERVAL_SEC = 0.2

USAGE_MAP = {
    0: "UNKNOWN",
    1: "MEDIA",
    2: "VOICE_COMM",
    3: "VOICE_COMM_SIGNALLING",
    4: "ALARM",
    5: "NOTIFICATION",
    6: "NOTIFICATION_RINGTONE",
    7: "NOTIF_COMM_REQUEST",
    8: "NOTIF_COMM_INSTANT",
    9: "NOTIF_COMM_DELAYED",
    10: "NOTIFICATION_EVENT",
    11: "ASSISTANCE_ACCESSIBILITY",
    12: "ASSISTANCE_NAVIGATION",
    13: "ASSISTANCE_SONIFICATION",
    14: "GAME",
    15: "VIRTUAL_SOURCE",
    16: "ASSISTANT",
    17: "CALL_ASSISTANT",
    1000: "EMERGENCY",
    1001: "SAFETY",
    1002: "VEHICLE_STATUS",
    1003: "ANNOUNCEMENT",
}

CONTENT_TYPE_MAP = {
    0: "UNKNOWN",
    1: "SPEECH",
    2: "MUSIC",
    3: "MOVIE",
    4: "SONIFICATION",
}

SOURCE_MAP = {
    0: "DEFAULT",
    1: "MIC",
    2: "VOICE_UPLINK",
    3: "VOICE_DOWNLINK",
    4: "VOICE_CALL",
    5: "CAMCORDER",
    6: "VOICE_RECOGNITION",
    7: "VOICE_COMMUNICATION",
    8: "REMOTE_SUBMIX",
    9: "UNPROCESSED",
    10: "VOICE_PERFORMANCE",
    1999: "ECHO_REFERENCE",
}

OUTPUT_FLAGS_MAP = {
    0x1: "DIRECT",
    0x2: "PRIMARY",
    0x4: "FAST",
    0x8: "DEEP_BUFFER",
    0x10: "COMPRESS_OFFLOAD",
    0x20: "NON_BLOCKING",
    0x40: "HW_AV_SYNC",
    0x80: "TTS",
    0x100: "RAW",
    0x200: "SYNC",
    0x400: "IEC958_NONAUDIO",
    0x800: "DIRECT_PCM",
    0x1000: "MMAP_NOIRQ",
    0x2000: "VOIP_RX",
    0x4000: "INCALL_MUSIC",
    0x8000: "GAPLESS_OFFLOAD",
    0x10000: "SPATIALIZER",
    0x20000: "ULTRASOUND",
}

INPUT_FLAGS_MAP = {
    0x1: "FAST",
    0x2: "HW_HOTWORD",
    0x4: "RAW_FREQ",
    0x8: "SYNC",
    0x10: "MMAP_NOIRQ",
    0x20: "VOIP_TX",
    0x40: "HW_AV_SYNC",
    0x80: "DIRECT",
    0x100: "ULTRASOUND",
}

AUDIO_FORMAT_MAP = {
    0x0: "DEFAULT",
    0x1: "PCM_16_BIT",
    0x2: "PCM_8_BIT",
    0x3: "PCM_32_BIT",
    0x4: "PCM_8_24_BIT",
    0x5: "PCM_FLOAT",
    0x6: "PCM_24_BIT_PACKED",
    0x01000000: "MP3",
    0x02000000: "AMR_NB",
    0x03000000: "AMR_WB",
    0x04000000: "AAC",
    0x05000000: "AAC_MAIN",
    0x06000000: "AAC_LC",
    0x07000000: "AAC_SSR",
    0x08000000: "AAC_LTP",
    0x09000000: "AAC_HE_V1",
    0x0A000000: "AAC_SCALABLE",
    0x0B000000: "AAC_ERLC",
    0x0C000000: "AAC_LD",
    0x0D000000: "AAC_HE_V2",
    0x0E000000: "AAC_ELD",
    0x0F000000: "AAC_XHE",
    0x13000000: "AC3",
    0x14000000: "E_AC3",
    0x1F000000: "OPUS",
}

DEVICE_OUT_MAP = {
    0x1: "EARPIECE",
    0x2: "SPEAKER",
    0x4: "WIRED_HEADSET",
    0x8: "WIRED_HEADPHONE",
    0x10: "BLUETOOTH_SCO",
    0x20: "BLUETOOTH_SCO_HEADSET",
    0x40: "BLUETOOTH_SCO_CARKIT",
    0x80: "BLUETOOTH_A2DP",
    0x100: "BLUETOOTH_A2DP_HEADPHONES",
    0x200: "BLUETOOTH_A2DP_SPEAKER",
    0x400: "HDMI",
    0x800: "ANLG_DOCK_HEADSET",
    0x1000: "DGTL_DOCK_HEADSET",
    0x2000: "USB_ACCESSORY",
    0x4000: "USB_DEVICE",
    0x8000: "REMOTE_SUBMIX",
    0x10000: "TELEPHONY_TX",
    0x20000: "LINE",
    0x40000: "HDMI_ARC",
    0x80000: "SPDIF",
    0x100000: "FM",
    0x200000: "AUX_LINE",
    0x400000: "SPEAKER_SAFE",
    0x800000: "IP",
    0x1000000: "BUS",
    0x2000000: "BLE_HEADSET",
    0x4000000: "BLE_SPEAKER",
    0x8000000: "BLE_BROADCAST",
}

DEVICE_IN_MAP = {
    0x1: "IN_COMMUNICATION",
    0x2: "IN_AMBIENT",
    0x4: "IN_BUILTIN_MIC",
    0x8: "IN_BLUETOOTH_SCO_HEADSET",
    0x10: "IN_WIRED_HEADSET",
    0x20: "IN_HDMI",
    0x40: "IN_TELEPHONY_RX",
    0x80: "IN_BACK_MIC",
    0x100: "IN_REMOTE_SUBMIX",
    0x200: "IN_ANLG_DOCK_HEADSET",
    0x400: "IN_DGTL_DOCK_HEADSET",
    0x800: "IN_USB_ACCESSORY",
    0x1000: "IN_USB_DEVICE",
    0x2000: "IN_FM_TUNER",
    0x4000: "IN_TV_TUNER",
    0x8000: "IN_LINE",
    0x10000: "IN_SPDIF",
    0x20000: "IN_BLUETOOTH_A2DP",
    0x40000: "IN_LOOPBACK",
    0x80000: "IN_IP",
    0x100000: "IN_BUS",
    0x200000: "IN_PROXY",
    0x400000: "IN_USB_HEADSET",
    0x800000: "IN_BLUETOOTH_BLE",
    0x1000000: "IN_HDMI_ARC",
    0x2000000: "IN_ECHO_REFERENCE",
    0x4000000: "IN_BLE_HEADSET",
}

AAUDIO_STATE_MAP = {
    0: "UNINITIALIZED",
    1: "UNKNOWN",
    2: "OPENING",
    3: "OPENED",
    4: "STARTING",
    5: "STARTED",
    6: "PAUSING",
    7: "PAUSED",
    8: "FLUSHING",
    9: "FLUSHED",
    10: "STOPPING",
    11: "STOPPED",
    12: "CLOSING",
    13: "CLOSED",
    14: "DISCONNECTED",
}

def format_usage(val):
    if val is None:
        return "UNKNOWN"
    if isinstance(val, str):
        if val.startswith("USAGE_"):
            return val[6:]
        if val.startswith("AUDIO_USAGE_"):
            return val[12:]
        try:
            val = int(val, 16 if "0x" in val else 10)
        except ValueError:
            return val
    return USAGE_MAP.get(val, f"USAGE_{val}")

def format_content_type(val):
    if val is None:
        return "UNKNOWN"
    if isinstance(val, str):
        if val.startswith("CONTENT_TYPE_"):
            return val[13:]
        if val.startswith("AUDIO_CONTENT_TYPE_"):
            return val[19:]
        try:
            val = int(val, 16 if "0x" in val else 10)
        except ValueError:
            return val
    return CONTENT_TYPE_MAP.get(val, f"CT_{val}")

def format_source(val):
    if val is None:
        return "DEFAULT"
    if isinstance(val, str):
        if val.startswith("AUDIO_SOURCE_"):
            return val[13:]
        if val.startswith("SOURCE_"):
            return val[7:]
        try:
            val = int(val, 16 if "0x" in val else 10)
        except ValueError:
            return val
    return SOURCE_MAP.get(val, f"SRC_{val}")

def format_flags(flags_val, is_input=False):
    if not flags_val:
        return "0x0"
    str_val = str(flags_val).strip()
    if not str_val.startswith("0x") and not str_val.isdigit():
        return str_val
    m = re.match(r"^(0x[0-9a-fA-F]+|\d+)", str_val)
    if m:
        num_str = m.group(1)
        try:
            val = int(num_str, 16 if num_str.startswith("0x") else 10)
            if val == 0:
                return "0x0"
            flag_map = INPUT_FLAGS_MAP if is_input else OUTPUT_FLAGS_MAP
            matched = [name for mask, name in flag_map.items() if (val & mask) == mask]
            return "|".join(matched) if matched else f"0x{val:X}"
        except Exception:
            pass
    return str_val

def format_format(fmt_val):
    if not fmt_val:
        return "DEFAULT"
    str_val = str(fmt_val).strip()
    if not str_val.startswith("0x") and not str_val.isdigit():
        return str_val.replace("AUDIO_FORMAT_", "")
    m = re.match(r"^(0x[0-9a-fA-F]+|\d+)", str_val)
    if m:
        num_str = m.group(1)
        try:
            val = int(num_str, 16 if num_str.startswith("0x") else 10)
            return AUDIO_FORMAT_MAP.get(val, f"0x{val:X}")
        except Exception:
            pass
    return str_val.replace("AUDIO_FORMAT_", "")

def format_devices(dev_val):
    if not dev_val:
        return "NONE"
    str_val = str(dev_val).strip()
    if not str_val.startswith("0x") and not str_val.isdigit():
        return str_val.replace("AUDIO_DEVICE_OUT_", "").replace("AUDIO_DEVICE_IN_", "")
    m = re.match(r"^(0x[0-9a-fA-F]+|\d+)", str_val)
    if m:
        num_str = m.group(1)
        try:
            val = int(num_str, 16 if num_str.startswith("0x") else 10)
            if val == 0:
                return "NONE"
            is_in = bool(val & 0x80000000)
            eff_val = val & 0x7FFFFFFF
            target_map = DEVICE_IN_MAP if is_in else DEVICE_OUT_MAP
            matched = [name for mask, name in target_map.items() if (eff_val & mask) == mask]
            return "|".join(matched) if matched else f"0x{val:X}"
        except Exception:
            pass
    return str_val.replace("AUDIO_DEVICE_OUT_", "").replace("AUDIO_DEVICE_IN_", "")


# -----------------------------------------------------------------------------
# DATA MODELS
# -----------------------------------------------------------------------------

class EventItem:
    def __init__(self, seq_id, category, tag, message, level="INFO", timestamp=None):
        self.seq_id = seq_id
        self.timestamp = timestamp or datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        self.category = category  # LOGCAT, METRICS, FLINGER, AUDIO_SVC, AAUDIO, BLUETOOTH
        self.tag = tag
        self.message = message
        self.level = level  # INFO, SUCCESS, WARN, ERROR, HIGHLIGHT, MUTED

    def __str__(self):
        return f"[{self.timestamp}] [{self.category:^9}] [{self.tag}] {self.message}"


class AudioObject:
    def __init__(self, key, obj_type, obj_id):
        self.key = key  # e.g. audio.track.62, audio.stream.5, audio.record.81
        self.obj_type = obj_type  # AudioTrack, AudioRecord, AudioStream, AudioMmap
        self.obj_id = str(obj_id)
        self.port_id = None
        self.session_id = None
        self.piid = None
        self.pid = 0
        self.uid = 0
        self.package_name = ""

        # Attributes
        self.usage = "UNKNOWN"
        self.content_type = "UNKNOWN"
        self.source = "DEFAULT"
        self.flags = "0x0"
        self.sample_rate = 0
        self.format = "DEFAULT"
        self.channel_count = 0
        self.channel_mask = ""
        self.perf_mode = ""
        self.sharing_mode = ""

        # Playback / Server metrics
        self.server_framecount_hex = "00000000"
        self.server_framecount = 0
        self.prev_server_framecount = 0
        self.frame_delta = 0
        self.last_frame_calc_time = time.time()
        self.frame_rate = 0.0

        # Gain & Muting
        self.gain_db = 0.0
        self.port_volume_db = 0.0
        self.is_muted = False
        self.mute_source = "none"

        # Lifecycle
        self.state = "CREATED"
        self.is_alive = True
        self.is_active = False
        self.first_seen = time.time()
        self.last_seen = time.time()
        self.last_dumpsys_seen = time.time()
        self.history = []  # list of dicts: {'time': str, 'event': str, 'details': str}
        self.underruns = 0
        self.xruns = 0

    def add_history(self, event, details=""):
        now_str = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        self.history.append({"time": now_str, "event": event, "details": details})
        self.last_seen = time.time()

    def update_framecount(self, new_val):
        now = time.time()
        if new_val != self.server_framecount:
            dt = max(0.001, now - self.last_frame_calc_time)
            self.frame_delta = new_val - self.server_framecount
            if self.frame_delta >= 0:
                self.frame_rate = self.frame_delta / dt
            else:
                self.frame_rate = 0.0
            self.prev_server_framecount = self.server_framecount
            self.server_framecount = new_val
            self.last_frame_calc_time = now
        elif now - self.last_frame_calc_time > 2.0:
            self.frame_rate = 0.0
            self.frame_delta = 0
        self.last_seen = now


class AudioThread:
    def __init__(self, io_handle, tid=0, name="AudioThread", thread_type="MIXER"):
        self.io_handle = io_handle
        self.tid = tid
        self.name = name
        self.thread_type = thread_type
        self.standby = True
        self.sample_rate = 0
        self.format = "PCM_16"
        self.channel_count = 2
        self.channel_mask = ""
        self.devices = "SPEAKER"
        self.patch_id = ""
        self.flags = ""

        # Frames & Stats
        self.frames_written = 0
        self.prev_frames = 0
        self.frame_delta = 0
        self.frame_rate = 0.0
        self.last_frame_time = time.time()
        self.timestamp_stats = ""

        # Bluetooth Latency
        self.bt_latency_enabled = False
        self.bt_supported_modes = ["FREE"]
        self.bt_current_mode = "FREE"

        # Lifecycle
        self.first_seen = time.time()
        self.last_seen = time.time()
        self.is_alive = True
        self.active_tracks_count = 0

    def update_frames(self, new_frames):
        now = time.time()
        if new_frames != self.frames_written:
            dt = max(0.001, now - self.last_frame_time)
            self.frame_delta = new_frames - self.frames_written
            if self.frame_delta >= 0:
                self.frame_rate = self.frame_delta / dt
            else:
                self.frame_rate = 0.0
            self.prev_frames = self.frames_written
            self.frames_written = new_frames
            self.last_frame_time = now
        elif now - self.last_frame_time > 2.0:
            self.frame_rate = 0.0
            self.frame_delta = 0
        self.last_seen = now


class AudioClientSummary:
    def __init__(self, pid, uid):
        self.pid = pid
        self.uid = uid
        self.package_name = ""
        self.track_keys = set()
        self.record_keys = set()
        self.stream_keys = set()
        self.usages = set()
        self.content_types = set()
        self.flags = set()
        self.first_seen = time.time()
        self.last_seen = time.time()
        self.total_frames = 0
        self.underruns = 0
        self.xruns = 0
        self.events_count = 0

    @property
    def tracks_count(self):
        return len(self.track_keys)

    @property
    def records_count(self):
        return len(self.record_keys)

    @property
    def streams_count(self):
        return len(self.stream_keys)


# -----------------------------------------------------------------------------
# CENTRAL STATE CONTAINER
# -----------------------------------------------------------------------------

class AudioMonitorState:
    def __init__(self, serial=None, poll_interval=1.0, lookback=2.0):
        self.serial = serial
        self.poll_interval = poll_interval
        self.lookback = lookback
        self.lock = threading.RLock()
        self.stop_event = threading.Event()

        # Monotonic sequence ID for events
        self.next_event_seq_id = 1

        # Audio Objects (Tracks / Records / Streams)
        self.objects = {}  # primary_key -> AudioObject
        self.historical_objects = {}  # key -> AudioObject (keeps all seen)

        # Cross-indexing dictionaries for object correlation
        self.port_to_key = {}
        self.piid_to_port = {}
        self.port_to_piid = {}
        self.session_to_ports = collections.defaultdict(set)
        self.uid_to_package_cache = {}

        # AudioFlinger Threads
        self.threads = {}  # io_handle -> AudioThread
        self.historical_threads = {}

        # Client summaries: (pid, uid) -> AudioClientSummary
        self.clients = {}

        # Rolling event log
        self.event_log = collections.deque(maxlen=2000)

        # Global Audio State
        self.master_volume = 1.0
        self.master_mute = False
        self.bt_active_device = None
        self.bt_a2dp_offload = False
        self.bt_codec = "UNKNOWN"
        self.bt_playback_state = "STOPPED"
        self.current_focus_owner = "None"

        # Stats
        self.start_time = time.time()
        self.total_events_processed = 0

    def add_event(self, category, tag, message, level="INFO"):
        with self.lock:
            seq_id = self.next_event_seq_id
            self.next_event_seq_id += 1
            event = EventItem(seq_id, category, tag, message, level)
            self.event_log.append(event)
            self.total_events_processed += 1

    def get_or_create_object(self, key, obj_type=None, obj_id=None, port_id=None):
        with self.lock:
            # Check if an existing object can be matched by port_id
            if port_id is not None and port_id in self.port_to_key:
                existing_key = self.port_to_key[port_id]
                if existing_key in self.objects:
                    obj = self.objects[existing_key]
                    if obj_type and obj.obj_type == "AudioObject":
                        obj.obj_type = obj_type
                    return obj

            # Direct key match
            if key in self.objects:
                obj = self.objects[key]
                if port_id is not None:
                    obj.port_id = port_id
                    self.port_to_key[port_id] = key
                return obj

            # Create new object
            if obj_type is None or obj_id is None:
                parts = key.split(".")
                if len(parts) >= 3:
                    obj_type = f"Audio{parts[1].capitalize()}"
                    obj_id = parts[2]
                else:
                    obj_type = "AudioObject"
                    obj_id = key

            obj = AudioObject(key, obj_type, obj_id)
            if port_id is not None:
                obj.port_id = port_id
                self.port_to_key[port_id] = key

            self.objects[key] = obj
            self.historical_objects[key] = obj
            return obj

    def bind_port_to_object(self, obj: AudioObject, port_id: int):
        with self.lock:
            obj.port_id = port_id
            self.port_to_key[port_id] = obj.key

    def find_object(self, port_id=None, piid=None, session_id=None, key=None):
        with self.lock:
            if key and key in self.objects:
                return self.objects[key]
            if port_id is not None and port_id in self.port_to_key:
                pk = self.port_to_key[port_id]
                if pk in self.objects:
                    return self.objects[pk]
            for obj in self.objects.values():
                if piid is not None and obj.piid == piid:
                    return obj
                if port_id is not None and obj.port_id == port_id:
                    return obj
                if session_id is not None and session_id > 0 and obj.session_id == session_id:
                    return obj
            return None

    def get_or_create_thread(self, io_handle):
        with self.lock:
            if io_handle not in self.threads:
                th = AudioThread(io_handle)
                self.threads[io_handle] = th
                self.historical_threads[io_handle] = th
            return self.threads[io_handle]

    def get_or_create_client(self, pid, uid, pkg_name=""):
        with self.lock:
            client_key = (int(pid), int(uid))
            if client_key not in self.clients:
                self.clients[client_key] = AudioClientSummary(pid, uid)
            client = self.clients[client_key]
            if pkg_name and (not client.package_name or client.package_name.startswith("uid")):
                client.package_name = pkg_name
            elif not client.package_name and uid in self.uid_to_package_cache:
                client.package_name = self.uid_to_package_cache[uid]
            return client

    def resolve_uid_package(self, uid):
        if uid in self.uid_to_package_cache:
            return self.uid_to_package_cache[uid]
        return ""

    def prune_dead_objects(self):
        """Prune objects that have been closed/dtor or marked inactive."""
        with self.lock:
            to_remove = [
                key
                for key, obj in self.objects.items()
                if not obj.is_alive or obj.state in ("CLOSED", "DTOR", "RELEASED")
            ]
            for key in to_remove:
                if key in self.objects:
                    del self.objects[key]

    def prune_historical_threads(self):
        """Remove threads from active view if not seen for > 60 seconds."""
        with self.lock:
            now = time.time()
            to_remove = []
            for handle, th in self.threads.items():
                if now - th.last_seen > 60.0:
                    th.is_alive = False
                    to_remove.append(handle)

            for handle in to_remove:
                if handle in self.threads:
                    del self.threads[handle]


# -----------------------------------------------------------------------------
# WORKER THREAD 1: STREAMING LOGCAT READER
# -----------------------------------------------------------------------------

class LogcatWorker(threading.Thread):
    def __init__(self, state: AudioMonitorState):
        super().__init__(name="LogcatWorker", daemon=True)
        self.state = state
        self.tags = (
            "AudioTrack",
            "AudioRecord",
            "AudioFlinger",
            "AudioPolicy",
            "AudioService",
            "AAudio",
            "Oboe",
            "bt_btif_av",
            "bt_audio_hal",
            "DeviceHalAidl",
            "Spatializer",
        )
        self.seen_lines = collections.deque(maxlen=2000)
        self.seen_lines_set = set()
        self.proc = None

    def stop(self):
        if self.proc:
            try:
                self.proc.terminate()
                self.proc.kill()
            except Exception:
                pass

    def run(self):
        adb_base = ["adb"]
        if self.state.serial:
            adb_base.extend(["-s", self.state.serial])

        # Step 1: Initial lookback based on user-configured lookback seconds
        start_dt = datetime.datetime.now() - datetime.timedelta(seconds=self.state.lookback)
        ts_filter = start_dt.strftime("%m-%d %H:%M:%S.000")
        lookback_success = False
        try:
            lookback_cmd = adb_base + [
                "logcat", "-d", "-T", ts_filter, "-v", "threadtime", "-b", "main", "-b", "system"
            ]
            res = subprocess.run(lookback_cmd, capture_output=True, text=True, timeout=5)
            if res.returncode == 0 and res.stdout:
                lookback_success = True
                for line in res.stdout.splitlines():
                    self._process_log_line(line, is_lookback=True)
        except Exception:
            pass

        if not lookback_success:
            # Fallback to fixed count if timestamp filtering failed or is not supported
            try:
                lookback_cmd = adb_base + [
                    "logcat", "-d", "-t", "100", "-v", "threadtime", "-b", "main", "-b", "system"
                ]
                res = subprocess.run(lookback_cmd, capture_output=True, text=True, timeout=5)
                if res.stdout:
                    for line in res.stdout.splitlines():
                        self._process_log_line(line, is_lookback=True)
            except Exception as e:
                self.state.add_event("LOGCAT", "Init", f"Lookback failed: {e}", "WARN")

        # Step 2: Continuous streaming starting from current time
        stream_cmd = adb_base + [
            "logcat", "-T", "1", "-v", "threadtime", "-b", "main", "-b", "system"
        ]
        while not self.state.stop_event.is_set():
            self.proc = None
            try:
                self.proc = subprocess.Popen(
                    stream_cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    bufsize=1,
                )
                for line in self.proc.stdout:
                    if self.state.stop_event.is_set():
                        break
                    self._process_log_line(line)
            except Exception as e:
                if not self.state.stop_event.is_set():
                    self.state.add_event("LOGCAT", "Error", f"Streaming error: {e}", "ERROR")
                    time.sleep(2.0)
            finally:
                if self.proc:
                    try:
                        self.proc.terminate()
                        self.proc.wait(timeout=0.5)
                    except Exception:
                        pass

    def _process_log_line(self, line, is_lookback=False):
        if not line or line.startswith("---"):
            return
        m = re.match(
            r"^\s*(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+(\d+)\s+"
            r"([VDIWEF])\s+([^:]+):\s*(.*)$",
            line,
        )
        if not m:
            return

        ts, pid, tid, level_char, tag, msg = m.groups()
        tag = tag.strip()

        if not any(tag.startswith(t) for t in self.tags):
            return

        line_hash = (ts, tag, msg[:60])
        if line_hash in self.seen_lines_set:
            return
        if len(self.seen_lines) >= self.seen_lines.maxlen:
            old_item = self.seen_lines.popleft()
            self.seen_lines_set.discard(old_item)
        self.seen_lines.append(line_hash)
        self.seen_lines_set.add(line_hash)

        level_map = {
            "V": "DEBUG", "D": "DEBUG", "I": "INFO",
            "W": "WARN", "E": "ERROR", "F": "ERROR"
        }
        level = level_map.get(level_char, "INFO")

        # Detect critical keywords
        if "setLatencyMode" in msg or "LOW_LATENCY" in msg or "FAST" in msg:
            level = "HIGHLIGHT"
        elif "underrun" in msg.lower() or "xrun" in msg.lower() or "overrun" in msg.lower():
            level = "WARN"
        elif "error" in msg.lower() or "denied" in msg.lower() or "fatal" in msg.lower():
            level = "ERROR"

        self.state.add_event("LOGCAT", tag, msg, level)


# -----------------------------------------------------------------------------
# WORKER THREAD 2: dumpsys media.metrics POLLER
# -----------------------------------------------------------------------------

class MediaMetricsWorker(threading.Thread):
    def __init__(self, state: AudioMonitorState):
        super().__init__(name="MediaMetricsWorker", daemon=True)
        self.state = state
        self.seen_slots = collections.deque(maxlen=10000)
        self.seen_slots_set = set()
        self.last_max_slot = -1

    def run(self):
        adb_base = ["adb"]
        if self.state.serial:
            adb_base.extend(["-s", self.state.serial])
        cmd = adb_base + ["shell", "dumpsys", "media.metrics"]

        line_pattern = re.compile(
            r"^\s*(\d+):\s*\{([^,]+),\s*\(([^)]*)\),\s*\(([^)]*)\),\s*\((.*)\)\}",
            re.MULTILINE,
        )
        prop_re = re.compile(r"([a-zA-Z0-9_\#\.\-]+)=([^,()]+|\([^)]*\))")

        while not self.state.stop_event.is_set():
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if res.returncode == 0 and res.stdout:
                    matches = line_pattern.findall(res.stdout)
                    current_max_slot = -1
                    for slot_str, key, ts, client_str, props_str in matches:
                        slot = int(slot_str)
                        if slot > current_max_slot:
                            current_max_slot = slot
                        slot_key = (slot, ts)
                        if slot_key in self.seen_slots_set:
                            continue
                        if len(self.seen_slots) >= self.seen_slots.maxlen:
                            old_slot = self.seen_slots.popleft()
                            self.seen_slots_set.discard(old_slot)
                        self.seen_slots.append(slot_key)
                        self.seen_slots_set.add(slot_key)

                        # Filter audio objects
                        if not (
                            key.startswith("audio.track.")
                            or key.startswith("audio.record.")
                            or key.startswith("audio.thread.")
                            or key.startswith("audio.stream.")
                            or key.startswith("audio.mmap.")
                        ):
                            continue

                        self._process_metric_item(key, ts, client_str, props_str, prop_re)

                    # Reset seen cache if slot counter rolled over or service restarted
                    if (
                        self.last_max_slot > 100
                        and current_max_slot >= 0
                        and current_max_slot < (self.last_max_slot // 2)
                    ):
                        self.seen_slots.clear()
                        self.seen_slots_set.clear()
                    if current_max_slot >= 0:
                        self.last_max_slot = current_max_slot
            except Exception as e:
                if not self.state.stop_event.is_set():
                    self.state.add_event(
                        "METRICS", "Error", f"dumpsys media.metrics error: {e}", "ERROR"
                    )

            self.state.stop_event.wait(self.state.poll_interval)

    def _process_metric_item(self, key, ts, client_str, props_str, prop_re):
        props = dict(prop_re.findall(props_str))

        # Parse client: (pkg, pid, uid) or (pid, uid)
        pkg_name, pid, uid = "", 0, 0
        client_parts = [c.strip() for c in client_str.split(",") if c.strip()]
        if len(client_parts) >= 3:
            pkg_name = client_parts[0]
            try:
                pid = int(client_parts[1])
                uid = int(client_parts[2])
            except ValueError:
                pass
        elif len(client_parts) == 2:
            try:
                pid = int(client_parts[0])
                uid = int(client_parts[1])
            except ValueError:
                pkg_name = client_parts[0]
                try:
                    uid = int(client_parts[1])
                except ValueError:
                    pass

        if pkg_name and uid > 0:
            with self.state.lock:
                self.state.uid_to_package_cache[uid] = pkg_name

        # Parse object type and ID
        parts = key.split(".")
        category_name = parts[1]  # track, record, thread, stream, mmap
        obj_id = parts[2] if len(parts) > 2 else "0"
        obj_type_str = f"Audio{category_name.capitalize()}"

        port_id = None
        if "portId" in props or "internalTrackId" in props:
            try:
                port_id = int(props.get("portId") or props.get("internalTrackId"))
            except ValueError:
                pass

        event_name = props.get("event#", "update")
        with self.state.lock:
            obj = self.state.get_or_create_object(key, obj_type_str, obj_id, port_id=port_id)
            obj.last_dumpsys_seen = time.time()
            if pkg_name and not obj.package_name:
                obj.package_name = pkg_name
            if pid > 0:
                obj.pid = pid
            if uid > 0:
                obj.uid = uid
            if port_id is not None:
                self.state.bind_port_to_object(obj, port_id)

            # Update AudioAttributes
            if "usage" in props:
                obj.usage = format_usage(props["usage"])
            if "contentType" in props:
                obj.content_type = format_content_type(props["contentType"])
            if "source" in props:
                obj.source = format_source(props["source"])
            if "flags" in props or "originalFlags" in props:
                is_input = (category_name == "record")
                obj.flags = format_flags(
                    props.get("flags") or props.get("originalFlags"), is_input=is_input
                )
            if "sampleRate" in props or "sampleRateClient" in props:
                try:
                    obj.sample_rate = int(props.get("sampleRate") or props.get("sampleRateClient"))
                except ValueError:
                    pass
            if "encoding" in props or "encodingHardware" in props:
                obj.format = format_format(props.get("encoding") or props.get("encodingHardware"))
            if "channelMask" in props:
                obj.channel_mask = props["channelMask"]
            if "channelCount" in props or "channelCountHardware" in props:
                try:
                    obj.channel_count = int(
                        props.get("channelCount") or props.get("channelCountHardware")
                    )
                except ValueError:
                    pass
            if "performanceMode" in props or "performanceModeActual" in props:
                obj.perf_mode = props.get("performanceModeActual") or props.get("performanceMode")
            if "sharingMode" in props or "sharingModeActual" in props:
                obj.sharing_mode = props.get("sharingModeActual") or props.get("sharingMode")
            if "playerIId" in props:
                try:
                    obj.piid = int(props["playerIId"])
                except ValueError:
                    pass

            # Underruns / XRuns
            if "underrun" in props:
                try:
                    obj.underruns = int(props["underrun"])
                except ValueError:
                    pass

            # Lifecycle transitions
            if event_name in ("server.ctor", "open", "create"):
                obj.state = "CREATED"
                obj.is_alive = True
            elif event_name == "start":
                obj.state = "STARTED"
                obj.is_alive = True
            elif event_name in ("stop", "pause"):
                obj.state = "STOPPED" if event_name == "stop" else "PAUSED"
            elif event_name in ("close", "dtor", "release", "endAAudioStream"):
                obj.state = "CLOSED"
                obj.is_alive = False
            elif "state" in props:
                obj.state = props["state"].replace("STATE_", "").replace("AAUDIO_STREAM_STATE_", "")
                if obj.state in ("CLOSED", "DISCONNECTED", "CLOSING"):
                    obj.is_alive = False

            if not obj.is_alive or obj.state in ("CLOSED", "DTOR", "RELEASED"):
                self.state.prune_dead_objects()

            # Add to history
            summary_details = ", ".join(f"{k}={v}" for k, v in list(props.items())[:4])
            obj.add_history(event_name, summary_details)

            # Update client summary
            if obj.pid > 0 and obj.uid > 0:
                client = self.state.get_or_create_client(obj.pid, obj.uid, obj.package_name)
                client.events_count += 1
                if obj.usage != "UNKNOWN":
                    client.usages.add(obj.usage)
                if obj.content_type != "UNKNOWN":
                    client.content_types.add(obj.content_type)
                if obj.flags != "0x0":
                    client.flags.add(obj.flags)
                if category_name == "track":
                    client.track_keys.add(obj.key)
                elif category_name == "record":
                    client.record_keys.add(obj.key)
                elif category_name in ("stream", "mmap"):
                    client.stream_keys.add(obj.key)

        # Emit log event
        evt_level = "INFO"
        if event_name in ("close", "dtor", "release"):
            evt_level = "WARN"
        elif event_name in ("start", "open"):
            evt_level = "SUCCESS"
        elif "underrun" in props_str.lower():
            evt_level = "WARN"

        self.state.add_event(
            "METRICS",
            key,
            f"Event: {event_name} | Client: {pkg_name} ({pid}/{uid}) | {summary_details}",
            evt_level,
        )


# -----------------------------------------------------------------------------
# WORKER THREAD 3: dumpsys media.audio_flinger POLLER
# -----------------------------------------------------------------------------

class AudioFlingerWorker(threading.Thread):
    def __init__(self, state: AudioMonitorState):
        super().__init__(name="AudioFlingerWorker", daemon=True)
        self.state = state

    def run(self):
        adb_base = ["adb"]
        if self.state.serial:
            adb_base.extend(["-s", self.state.serial])
        cmd = adb_base + ["shell", "dumpsys", "media.audio_flinger"]

        while not self.state.stop_event.is_set():
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if (
                    res.returncode == 0
                    and res.stdout
                    and ("thread " in res.stdout or "I/O handle" in res.stdout)
                ):
                    self._parse_audio_flinger(res.stdout)
            except Exception as e:
                if not self.state.stop_event.is_set():
                    self.state.add_event(
                        "FLINGER", "Error", f"dumpsys audio_flinger error: {e}", "ERROR"
                    )

            self.state.stop_event.wait(self.state.poll_interval)

    def _parse_audio_flinger(self, text):
        now = time.time()
        # Parse Master Volume & Mute
        mvol_m = re.search(r"Master volume:\s*([0-9\.]+)", text)
        mmute_m = re.search(r"Master mute:\s*(on|off)", text)
        with self.state.lock:
            if mvol_m:
                try:
                    self.state.master_volume = float(mvol_m.group(1))
                except ValueError:
                    pass
            if mmute_m:
                self.state.master_mute = (mmute_m.group(1) == "on")

        # Parse Patches
        patches = {}
        for pm in re.finditer(
            r"Patch\s+(\d+):.*?thread\s+(0x[0-9a-fA-F]+).*?"
            r"first device type\s+(?:0x)?([0-9a-fA-F]+)",
            text,
        ):
            patch_id, th_addr, dev_type = pm.groups()
            patches[th_addr.lower()] = (patch_id, dev_type)

        # Parse Threads (including Spatializer threads)
        thread_blocks = re.split(
            r"\n(?=(?:Output|Input|MMAP Playback|MMAP Record|Spatializer) thread )", text
        )
        seen_threads = set()
        seen_tracks = set()

        for block in thread_blocks[1:]:
            header_line = block.splitlines()[0]
            thm = re.match(
                r"(Output|Input|MMAP Playback|MMAP Record|Spatializer) thread\s+"
                r"(0x[0-9a-fA-F]+),\s*name\s*([^,]+),\s*tid\s*(\d+),\s*type\s*(\d+)\s*\(([^)]+)\):",
                header_line,
            )
            if not thm:
                continue

            th_cat, th_addr, th_name, tid_s, type_num, type_name = thm.groups()
            io_m = re.search(r"I/O handle:\s*(\d+)", block)
            io_handle = int(io_m.group(1)) if io_m else int(tid_s)
            seen_threads.add(io_handle)

            with self.state.lock:
                th = self.state.get_or_create_thread(io_handle)
                th.tid = int(tid_s)
                th.name = th_name.strip()
                th.thread_type = type_name.strip()
                th.last_seen = now
                th.is_alive = True

                # Standby
                sb_m = re.search(r"Standby:\s*(yes|no)", block)
                if sb_m:
                    th.standby = (sb_m.group(1) == "yes")

                # Sample rate & Format
                sr_m = re.search(r"Sample rate:\s*(\d+)\s*Hz", block)
                if sr_m:
                    th.sample_rate = int(sr_m.group(1))
                fmt_m = re.search(r"HAL format:\s*([^\n]+)", block)
                if fmt_m:
                    th.format = format_format(fmt_m.group(1).strip())
                ch_m = re.search(r"Channel count:\s*(\d+)", block)
                if ch_m:
                    th.channel_count = int(ch_m.group(1))

                # Devices & Flags
                dev_m = re.search(r"(?:Output devices|Input device|Devices):\s*([^\n]+)", block)
                if dev_m:
                    th.devices = format_devices(dev_m.group(1).strip())
                flg_m = re.search(
                    r"AudioStream(?:Out|In):\s*0x[0-9a-fA-F]+\s+flags\s+(0x[0-9a-fA-F]+[^\n]*)",
                    block
                )
                if flg_m:
                    is_in = ("Input" in th_cat or "Record" in th_cat)
                    th.flags = format_flags(flg_m.group(1).strip(), is_input=is_in)

                # Frames written / read
                frm_m = re.search(r"Frames (?:written|read):\s*(\d+)", block)
                if frm_m:
                    th.update_frames(int(frm_m.group(1)))

                # Latency & Stats
                ts_m = re.search(r"Timestamp stats:\s*([^\n]+)", block)
                if ts_m:
                    th.timestamp_stats = ts_m.group(1).strip()

                # Bluetooth Latency Modes
                th.bt_latency_enabled = ("Bluetooth latency modes are enabled" in block)
                supp_m = re.search(r"Supported latency modes:\s*([^\n]+)", block)
                if supp_m:
                    raw_supp = supp_m.group(1).strip()
                    modes = re.findall(
                        r"\b(FREE|LOW|DYNAMIC_SPATIAL_AUDIO_SOFTWARE|"
                        r"DYNAMIC_SPATIAL_AUDIO_HARDWARE)\b",
                        raw_supp
                    )
                    th.bt_supported_modes = modes if modes else [raw_supp]

                curr_m = re.search(
                    r"(?:Current latency modes|Latency mode|Set latency mode):\s*([^\n]+)",
                    block
                )
                if curr_m:
                    raw_curr = curr_m.group(1).strip()
                    cur_modes = re.findall(
                        r"\b(FREE|LOW|DYNAMIC_SPATIAL_AUDIO_SOFTWARE|"
                        r"DYNAMIC_SPATIAL_AUDIO_HARDWARE)\b",
                        raw_curr
                    )
                    new_mode = cur_modes[0] if cur_modes else raw_curr
                    if new_mode != th.bt_current_mode and th.bt_current_mode != "FREE":
                        self.state.add_event(
                            "FLINGER",
                            f"Th#{io_handle}",
                            f"BT Latency Mode transition: {th.bt_current_mode} -> {new_mode}",
                            "HIGHLIGHT",
                        )
                    th.bt_current_mode = new_mode

                # Patch
                if th_addr.lower() in patches:
                    th.patch_id = f"Patch {patches[th_addr.lower()][0]}"

            # Parse Tracks inside thread
            tracks_match = re.search(
                r"\n\s*\d+\s+(?:Record\s+)?Tracks(?:\s+of\s+which\s+(\d+)\s+are\s+active)?\n"
                r"(.*?)(?=\n\s*(?:Fast tracks|0 Effect Chains|\d+ Effect Chains|"
                r"Local log|Output thread|Input thread|MMAP|Spatializer|$))",
                block,
                re.DOTALL,
            )
            if tracks_match:
                active_count = int(tracks_match.group(1)) if tracks_match.group(1) else 0
                th.active_tracks_count = active_count
                is_record_thread = (
                    "Input" in th_cat or "Record" in th_cat or "RECORD" in type_name.upper()
                )
                track_lines = [l.strip() for l in tracks_match.group(2).splitlines() if l.strip()]
                for tl in track_lines:
                    if (
                        "Active" in tl or "Server FrmCnt" in tl
                        or tl.startswith("Type") or tl.startswith("Index")
                    ):
                        continue
                    self._parse_flinger_track_line(tl, io_handle, is_record_thread, seen_tracks)

        # Update liveness of threads and tracks
        with self.state.lock:
            for handle, th in self.state.threads.items():
                if handle not in seen_threads:
                    th.is_alive = False
            self.state.prune_historical_threads()

            # Mark dead tracks if not present in current AudioFlinger dump
            # Give newly registered objects a 2-second grace period
            for key, obj in list(self.state.objects.items()):
                if obj.obj_type in ("AudioTrack", "AudioRecord"):
                    if now - obj.first_seen < 2.0:
                        continue
                    is_in_flinger = (
                        key in seen_tracks
                        or obj.obj_id in seen_tracks
                        or (obj.obj_id.isdigit() and int(obj.obj_id) in seen_tracks)
                        or (obj.port_id is not None and obj.port_id in seen_tracks)
                        or (obj.port_id is not None and f"port_{obj.port_id}" in seen_tracks)
                    )
                    if not is_in_flinger:
                        obj.is_alive = False
                        obj.state = "CLOSED"
            self.state.prune_dead_objects()

    def _parse_flinger_track_line(self, line, io_handle, is_record_thread, seen_tracks):
        tokens = line.split()
        if len(tokens) < 10:
            return

        try:
            active_candidates = [i for i, t in enumerate(tokens) if t in ("yes", "no")]
            if not active_candidates:
                return
            active_idx = active_candidates[0]
            is_active = (tokens[active_idx] == "yes")

            if is_record_thread or active_idx == 0:
                # Record Track Format: Active Id Client Session Port Id S Flags
                #                      Format Chn mask SRate Source Server FrmCnt ...
                track_id = int(tokens[active_idx + 1]) if len(tokens) > active_idx + 1 else 0
                client_str = tokens[active_idx + 2] if len(tokens) > active_idx + 2 else "0"
                pid, uid = 0, 0
                if "/" in client_str:
                    p1, p2 = client_str.split("/")[:2]
                    pid = int(p1) if p1 else 0
                    uid = int(p2) if p2 else 0
                sess_idx = active_idx + 3
                session_id = int(tokens[sess_idx]) if len(tokens) > sess_idx else 0
                port_id = int(tokens[sess_idx + 1]) if len(tokens) > sess_idx + 1 else 0
                track_state = tokens[sess_idx + 2] if len(tokens) > sess_idx + 2 else "A"

                server_frm_dec = 0
                server_frm_hex = "00000000"
                # Find hex framecount token (8 hex digits)
                for tok in tokens[sess_idx + 3:]:
                    if len(tok) == 8 and re.match(r"^[0-9a-fA-F]{8}$", tok):
                        server_frm_hex = tok
                        server_frm_dec = int(tok, 16)
                        break

                key = f"audio.record.{track_id}"
                seen_tracks.add(key)
                seen_tracks.add(str(track_id))
                seen_tracks.add(track_id)
                if port_id:
                    seen_tracks.add(port_id)
                    seen_tracks.add(f"port_{port_id}")

                with self.state.lock:
                    obj = self.state.get_or_create_object(
                        key, "AudioRecord", track_id, port_id=port_id
                    )
                    obj.last_dumpsys_seen = time.time()
                    obj.session_id = session_id
                    obj.pid = pid
                    obj.uid = uid
                    obj.is_active = is_active
                    obj.state = (
                        "ACTIVE" if is_active else ("PAUSED" if track_state == "P" else "IDLE")
                    )
                    obj.is_alive = True
                    obj.server_framecount_hex = server_frm_hex
                    obj.update_framecount(server_frm_dec)
                    if len(tokens) > sess_idx + 7:
                        obj.flags = format_flags(tokens[sess_idx + 3], is_input=True)
                        obj.format = format_format(tokens[sess_idx + 4])
                        try:
                            obj.sample_rate = int(tokens[sess_idx + 6])
                        except ValueError:
                            pass
                        obj.source = format_source(tokens[sess_idx + 7])
                    if pid > 0 and uid > 0:
                        client = self.state.get_or_create_client(pid, uid, obj.package_name)
                        client.record_keys.add(key)
                        if obj.source != "DEFAULT":
                            client.usages.add(obj.source)
                        if obj.flags != "0x0":
                            client.flags.add(obj.flags)
                return

            # Playback Track Format:
            # Type Id Active Client Session Port Id S Flags Format Chn mask SRate ST
            # Usg CT G db L dB R dB VS dB [PortVol dB] [PortMuted] Server FrmCnt ...
            track_id = int(tokens[active_idx - 1])
            client_str = tokens[active_idx + 1]
            pid, uid = 0, 0
            if "/" in client_str:
                p1, p2 = client_str.split("/")[:2]
                pid = int(p1) if p1 else 0
                uid = int(p2) if p2 else 0
                sess_idx = active_idx + 2
            else:
                pid = int(client_str)
                uid = int(tokens[active_idx + 2])
                sess_idx = active_idx + 3

            session_id = int(tokens[sess_idx])
            port_id = int(tokens[sess_idx + 1])
            track_state = tokens[sess_idx + 2]

            # Look for PortMuted if present
            mute_candidates = [
                i for i, t in enumerate(tokens) if i > active_idx and t in ("false", "true")
            ]
            port_muted = False
            gain_db = 0.0
            port_vol = 0.0
            server_frm_hex = "00000000"
            server_frm_dec = 0
            usg_str = "UNKNOWN"
            ct_str = "UNKNOWN"
            srate = 0

            if mute_candidates:
                mute_idx = mute_candidates[0]
                port_muted = (tokens[mute_idx] == "true")
                if len(tokens) > mute_idx + 1:
                    server_frm_hex = tokens[mute_idx + 1]
                    try:
                        server_frm_dec = int(server_frm_hex, 16)
                    except ValueError:
                        pass
                try:
                    port_vol = float(tokens[mute_idx - 1])
                    gain_db = float(tokens[mute_idx - 5])
                    ct_str = format_content_type(int(tokens[mute_idx - 6], 16))
                    usg_str = format_usage(int(tokens[mute_idx - 7], 16))
                    srate = int(tokens[mute_idx - 9])
                except Exception:
                    pass
            else:
                # Fallback for builds without PortMuted: search for 8-digit hex Server FrmCnt
                for i, tok in enumerate(tokens[sess_idx + 3:], start=sess_idx + 3):
                    if len(tok) == 8 and re.match(r"^[0-9a-fA-F]{8}$", tok):
                        server_frm_hex = tok
                        try:
                            server_frm_dec = int(tok, 16)
                            if i >= 5:
                                gain_db = float(tokens[i - 5])
                        except Exception:
                            pass
                        break

            key = f"audio.track.{track_id}"
            seen_tracks.add(key)
            seen_tracks.add(str(track_id))
            seen_tracks.add(track_id)
            if port_id:
                seen_tracks.add(port_id)
                seen_tracks.add(f"port_{port_id}")

            with self.state.lock:
                obj = self.state.get_or_create_object(key, "AudioTrack", track_id, port_id=port_id)
                obj.last_dumpsys_seen = time.time()
                obj.session_id = session_id
                obj.pid = pid
                obj.uid = uid
                obj.is_active = is_active
                obj.state = "ACTIVE" if is_active else ("PAUSED" if track_state == "P" else "IDLE")
                obj.is_alive = True
                if srate > 0:
                    obj.sample_rate = srate
                obj.gain_db = gain_db
                obj.port_volume_db = port_vol
                obj.is_muted = port_muted
                obj.server_framecount_hex = server_frm_hex
                obj.update_framecount(server_frm_dec)
                if usg_str != "UNKNOWN":
                    obj.usage = usg_str
                if ct_str != "UNKNOWN":
                    obj.content_type = ct_str

                if pid > 0 and uid > 0:
                    client = self.state.get_or_create_client(pid, uid, obj.package_name)
                    client.track_keys.add(key)
                    if obj.usage != "UNKNOWN":
                        client.usages.add(obj.usage)
                    if obj.content_type != "UNKNOWN":
                        client.content_types.add(obj.content_type)
        except Exception:
            pass


# -----------------------------------------------------------------------------
# WORKER THREAD 4: dumpsys audio POLLER (Java AudioService)
# -----------------------------------------------------------------------------

class AudioServiceWorker(threading.Thread):
    def __init__(self, state: AudioMonitorState):
        super().__init__(name="AudioServiceWorker", daemon=True)
        self.state = state
        self.seen_playback_lines = collections.deque(maxlen=2000)
        self.seen_playback_set = set()
        self.seen_focus_lines = collections.deque(maxlen=2000)
        self.seen_focus_set = set()
        self.seen_device_lines = collections.deque(maxlen=2000)
        self.seen_device_set = set()
        self.seen_vol_lines = collections.deque(maxlen=2000)
        self.seen_vol_set = set()

    def _add_seen(self, deque_obj, set_obj, item):
        if item in set_obj:
            return False
        if len(deque_obj) >= deque_obj.maxlen:
            old = deque_obj.popleft()
            set_obj.discard(old)
        deque_obj.append(item)
        set_obj.add(item)
        return True

    def run(self):
        adb_base = ["adb"]
        if self.state.serial:
            adb_base.extend(["-s", self.state.serial])
        cmd = adb_base + ["shell", "dumpsys", "audio"]

        while not self.state.stop_event.is_set():
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if (
                    res.returncode == 0
                    and res.stdout
                    and ("PlaybackActivityMonitor" in res.stdout or "players:" in res.stdout)
                ):
                    self._parse_audio_dumpsys(res.stdout)
            except Exception as e:
                if not self.state.stop_event.is_set():
                    self.state.add_event(
                        "AUDIO_SVC", "Error", f"dumpsys audio error: {e}", "ERROR"
                    )

            self.state.stop_event.wait(self.state.poll_interval)

    def _parse_audio_dumpsys(self, text):
        # 1. Parse current piid to portId map
        piid_map_match = re.search(
            r"current piid to portId map:\n(.*?)(?=\n\s*(?:###|##|#|$))",
            text,
            re.DOTALL,
        )
        if piid_map_match:
            for m in re.finditer(r"piid:(\d+)\s*->\s*portId:(\d+)", piid_map_match.group(1)):
                piid = int(m.group(1))
                port_id = int(m.group(2))
                with self.state.lock:
                    self.state.piid_to_port[piid] = port_id
                    self.state.port_to_piid[port_id] = piid

        # 2. Parse active players in PlaybackActivityMonitor
        players_match = re.search(
            r"players:\n(.*?)(?=\n\s*(?:ducked|faded|muted|banned|current piid|###|##|#|$))",
            text,
            re.DOTALL,
        )
        if players_match:
            for line in players_match.group(1).splitlines():
                if "AudioPlaybackConfiguration" not in line:
                    continue
                self._parse_player_config_line(line)

        # 3. Parse Playback activity log
        playback_act_match = re.search(
            r"### Playback activity\n(.*?)(?=\n\s*(?:##|###|#|$))",
            text,
            re.DOTALL,
        )
        if playback_act_match:
            for line in playback_act_match.group(1).splitlines():
                line = line.strip()
                if (
                    not line
                    or not self._add_seen(self.seen_playback_lines, self.seen_playback_set, line)
                ):
                    continue
                self._process_playback_activity_line(line)

        # 4. Parse MediaFocusControl focus commands
        focus_match = re.search(
            r"focus commands as seen by MediaFocusControl\n(.*?)"
            r"(?=\n\s*(?:Multi Audio Focus|##|###|#|$))",
            text,
            re.DOTALL,
        )
        if focus_match:
            for line in focus_match.group(1).splitlines():
                line = line.strip()
                if (
                    not line
                    or not self._add_seen(self.seen_focus_lines, self.seen_focus_set, line)
                ):
                    continue
                self._process_focus_line(line)

        # 5. Parse Device Connections
        dev_conn_match = re.search(
            r"### Device connections\n(.*?)(?=\n\s*(?:###|##|#|$))",
            text,
            re.DOTALL,
        )
        if dev_conn_match:
            for line in dev_conn_match.group(1).splitlines():
                line = line.strip()
                if (
                    not line
                    or not self._add_seen(self.seen_device_lines, self.seen_device_set, line)
                ):
                    continue
                self._process_device_conn_line(line)

        # 6. Parse Volume changes & Mute commands
        vol_match = re.search(
            r"### Volume changes\n(.*?)(?=\n\s*(?:###|##|#|$))",
            text,
            re.DOTALL,
        )
        if vol_match:
            for line in vol_match.group(1).splitlines():
                line = line.strip()
                if not line or not self._add_seen(self.seen_vol_lines, self.seen_vol_set, line):
                    continue
                self._process_volume_line(line)

    def _parse_player_config_line(self, line):
        piid_m = re.search(r"piid:(\d+)", line)
        if not piid_m:
            return
        piid = int(piid_m.group(1))
        upid_m = re.search(r"u/pid:(\d+)/(\d+)", line)
        uid = int(upid_m.group(1)) if upid_m else 0
        pid = int(upid_m.group(2)) if upid_m else 0
        sess_m = re.search(r"sessionId:(-?\d+)", line)
        session_id = int(sess_m.group(1)) if sess_m else None
        state_m = re.search(r"state:(\w+)", line)
        state_str = state_m.group(1) if state_m else "idle"
        mute_m = re.search(r"mutedState:([^\s]+)", line)
        muted_state = mute_m.group(1) if mute_m else "none"

        usg_m = re.search(r"usage=([^\s]+)", line)
        usage_str = format_usage(usg_m.group(1)) if usg_m else "UNKNOWN"
        ct_m = re.search(r"content=([^\s]+)", line)
        ct_str = format_content_type(ct_m.group(1)) if ct_m else "UNKNOWN"
        flg_m = re.search(r"flags=([^\s]+)", line)
        flg_str = format_flags(flg_m.group(1)) if flg_m else "0x0"

        with self.state.lock:
            port_id = self.state.piid_to_port.get(piid)
            matched_obj = self.state.find_object(port_id=port_id, piid=piid, session_id=session_id)

            if matched_obj:
                matched_obj.piid = piid
                matched_obj.pid = pid
                matched_obj.uid = uid
                matched_obj.state = state_str.upper()
                matched_obj.usage = usage_str
                matched_obj.content_type = ct_str
                matched_obj.flags = flg_str
                matched_obj.is_muted = (muted_state != "none")
                matched_obj.mute_source = muted_state
                matched_obj.is_alive = (state_str.lower() != "released")
            self.state.prune_dead_objects()

    def _process_playback_activity_line(self, line):
        lvl = "INFO"
        if "new player" in line or "event:started" in line:
            lvl = "SUCCESS"
        elif "event:muted" in line:
            lvl = "MUTED"
        elif "releasing player" in line or "event:stopped" in line:
            lvl = "WARN"

        port_map_m = re.search(r"port updated portId:\[(\d+)\] mapped to player piid:(\d+)", line)
        if port_map_m:
            port_id = int(port_map_m.group(1))
            piid = int(port_map_m.group(2))
            with self.state.lock:
                self.state.piid_to_port[piid] = port_id
                self.state.port_to_piid[port_id] = piid

        mute_m = re.search(r"player piid:(\d+) event:muted updated source:([^\s]+)", line)
        if mute_m:
            piid = int(mute_m.group(1))
            mute_src = mute_m.group(2)
            with self.state.lock:
                port_id = self.state.piid_to_port.get(piid)
                obj = self.state.find_object(port_id=port_id, piid=piid)
                if obj:
                    obj.is_muted = (mute_src != "none")
                    obj.mute_source = mute_src

        rel_m = re.search(r"releasing player piid:(\d+)", line)
        if rel_m:
            piid = int(rel_m.group(1))
            with self.state.lock:
                port_id = self.state.piid_to_port.get(piid)
                obj = self.state.find_object(port_id=port_id, piid=piid)
                if obj:
                    obj.is_alive = False
                    obj.state = "RELEASED"
                self.state.prune_dead_objects()

        self.state.add_event("AUDIO_SVC", "Playback", line, lvl)

    def _process_focus_line(self, line):
        lvl = "HIGHLIGHT" if "requestAudioFocus" in line else "INFO"
        calling_m = re.search(r"callingPack=([^\s]+)", line)
        if calling_m and "requestAudioFocus" in line:
            with self.state.lock:
                self.state.current_focus_owner = calling_m.group(1)
        self.state.add_event("AUDIO_SVC", "Focus", line, lvl)

    def _process_device_conn_line(self, line):
        lvl = "HIGHLIGHT" if "connected" in line.lower() else "INFO"
        self.state.add_event("AUDIO_SVC", "DeviceConn", line, lvl)

    def _process_volume_line(self, line):
        self.state.add_event("AUDIO_SVC", "Volume", line, "INFO")


# -----------------------------------------------------------------------------
# WORKER THREAD 5: dumpsys aaudioservice / media.aaudio POLLER
# -----------------------------------------------------------------------------

class AAudioServiceWorker(threading.Thread):
    def __init__(self, state: AudioMonitorState):
        super().__init__(name="AAudioServiceWorker", daemon=True)
        self.state = state
        self.seen_handles = set()
        self.service_name = "media.aaudio"
        self.service_found = False

    def run(self):
        adb_base = ["adb"]
        if self.state.serial:
            adb_base.extend(["-s", self.state.serial])

        while not self.state.stop_event.is_set():
            try:
                cmd = adb_base + ["shell", "dumpsys", self.service_name]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if res.returncode == 0 and "Can't find service" in res.stdout:
                    if not self.service_found:
                        self.service_name = (
                            "aaudioservice" if self.service_name == "media.aaudio"
                            else "media.aaudio"
                        )
                elif res.returncode == 0 and res.stdout:
                    self.service_found = True
                    self._parse_aaudio_dump(res.stdout)
            except Exception as e:
                if not self.state.stop_event.is_set():
                    self.state.add_event(
                        "AAUDIO", "Error",
                        f"dumpsys {self.service_name} error: {e}", "ERROR"
                    )

            self.state.stop_event.wait(self.state.poll_interval)

    def _parse_aaudio_dump(self, text):
        now = time.time()
        stream_matches = list(re.finditer(
            r"^\s*(0x[0-9a-fA-F]+)\s+(\d+)\s+(\d+)\s+(yes|no)\s+(\d+)\s+(0x[0-9a-fA-F]+|\d+)\s+"
            r"(\d+)\s+(\d+)\s+(0x[0-9a-fA-F]+|\d+)\s+(\d+)\s+(0x[0-9a-fA-F]+|\d+)\s+(\d+)\s+(\d+)",
            text,
            re.MULTILINE,
        ))
        seen_ports = set()
        seen_keys = set()

        for sm in stream_matches:
            (
                handle, uid_s, port_s, run_s, state_num_s, fmt_s, burst_s,
                chan_s, mask_s, cap_s, hw_fmt_s, hw_chan_s, hw_rate_s
            ) = sm.groups()
            port_id = int(port_s)
            uid = int(uid_s)
            is_running = (run_s.lower() == "yes")
            state_num = int(state_num_s)
            state_name = AAUDIO_STATE_MAP.get(state_num, f"STATE_{state_num}")

            key = f"audio.stream.{port_id}"
            seen_ports.add(port_id)
            seen_keys.add(key)
            seen_keys.add(f"audio.mmap.{port_id}")
            seen_keys.add(str(port_id))
            with self.state.lock:
                obj = self.state.get_or_create_object(key, "AudioStream", port_id, port_id=port_id)
                obj.last_dumpsys_seen = now
                obj.port_id = port_id
                obj.uid = uid
                obj.is_active = is_running
                obj.state = state_name
                obj.is_alive = (state_name not in ("CLOSED", "DISCONNECTED", "CLOSING"))
                obj.format = format_format(fmt_s)
                obj.channel_count = int(chan_s)
                obj.sample_rate = int(hw_rate_s)
                obj.perf_mode = "LOW_LATENCY"
                obj.sharing_mode = "EXCLUSIVE"

                if uid > 0:
                    client = self.state.get_or_create_client(0, uid, obj.package_name)
                    client.stream_keys.add(key)

                if handle not in self.seen_handles:
                    self.seen_handles.add(handle)
                    self.state.add_event(
                        "AAUDIO",
                        f"Stream#{port_id}",
                        f"New AAudio stream handle {handle} (UID {uid}, "
                        f"Rate {hw_rate_s}Hz, Burst {burst_s})",
                        "SUCCESS",
                    )

        # Cross-verify AAudio streams with seen_ports / seen_keys
        with self.state.lock:
            for key, obj in list(self.state.objects.items()):
                if obj.obj_type in ("AudioStream", "AudioMmap"):
                    if now - obj.first_seen < 2.0:
                        continue
                    is_in_aaudio = (
                        key in seen_keys
                        or (obj.port_id is not None and obj.port_id in seen_ports)
                        or (obj.obj_id.isdigit() and int(obj.obj_id) in seen_ports)
                        or obj.obj_id in seen_keys
                    )
                    if not is_in_aaudio:
                        obj.is_alive = False
                        obj.state = "CLOSED"
            self.state.prune_dead_objects()


# -----------------------------------------------------------------------------
# WORKER THREAD 6: dumpsys bluetooth_manager POLLER
# -----------------------------------------------------------------------------

class BluetoothManagerWorker(threading.Thread):
    def __init__(self, state: AudioMonitorState):
        super().__init__(name="BluetoothManagerWorker", daemon=True)
        self.state = state
        self.seen_bt_events = collections.deque(maxlen=2000)
        self.seen_bt_set = set()

    def run(self):
        adb_base = ["adb"]
        if self.state.serial:
            adb_base.extend(["-s", self.state.serial])
        cmd = adb_base + ["shell", "dumpsys", "bluetooth_manager"]

        while not self.state.stop_event.is_set():
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if res.returncode == 0 and res.stdout:
                    self._parse_bt_dump(res.stdout)
            except Exception as e:
                if not self.state.stop_event.is_set():
                    self.state.add_event(
                        "BLUETOOTH", "Error", f"dumpsys bluetooth_manager error: {e}", "ERROR"
                    )

            self.state.stop_event.wait(self.state.poll_interval)

    def _parse_bt_dump(self, text):
        # 1. Active Device
        act_m = re.search(r"mActiveDevice:\s*([0-9a-fA-F:]{17})", text)
        with self.state.lock:
            if act_m:
                dev = act_m.group(1)
                if dev != self.state.bt_active_device:
                    self.state.bt_active_device = dev
                    self.state.add_event(
                        "BLUETOOTH", "A2DP", f"Active Bluetooth Device changed to {dev}",
                        "HIGHLIGHT"
                    )
            elif "mActiveDevice: null" in text:
                self.state.bt_active_device = None

            # 2. A2DP Offload
            offload_m = re.search(r"mA2dpOffloadEnabled:\s*(true|false)", text)
            if offload_m:
                self.state.bt_a2dp_offload = (offload_m.group(1) == "true")

        # 3. Audio Playback State Events
        btaudio_match = re.search(
            r"BTAudio Audio Playback State Events:\n(.*?)"
            r"(?=\n\s*(?:BTAudio Media Key Events|Profile:|$))",
            text,
            re.DOTALL,
        )
        if btaudio_match:
            for line in btaudio_match.group(1).splitlines():
                line = line.strip()
                if not line or line in self.seen_bt_set:
                    continue
                if len(self.seen_bt_events) >= self.seen_bt_events.maxlen:
                    old = self.seen_bt_events.popleft()
                    self.seen_bt_set.discard(old)
                self.seen_bt_events.append(line)
                self.seen_bt_set.add(line)

                lvl = "INFO"
                with self.state.lock:
                    if "Non-active -> Active" in line or "state=PLAYING" in line:
                        lvl = "SUCCESS"
                        self.state.bt_playback_state = "PLAYING"
                    elif "Active -> Non-active" in line or "state=STOPPED" in line:
                        lvl = "WARN"
                        self.state.bt_playback_state = "STOPPED"

                self.state.add_event("BLUETOOTH", "AVRCP", line, lvl)


# -----------------------------------------------------------------------------
# DISPLAY: CURSES 3-PANEL INTERFACE
# -----------------------------------------------------------------------------

class CursesDisplay:
    def __init__(self, state: AudioMonitorState):
        self.state = state

    def render(self, stdscr):
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        has_color = curses.has_colors()
        if has_color:
            try:
                curses.use_default_colors()
            except curses.error:
                pass
            try:
                curses.init_pair(1, curses.COLOR_GREEN, -1)   # Success / Active
                curses.init_pair(2, curses.COLOR_YELLOW, -1)  # Warnings / Muted / Paused
                curses.init_pair(3, curses.COLOR_RED, -1)     # Errors / Dead
                curses.init_pair(4, curses.COLOR_CYAN, -1)    # Highlights / BT Latency
                curses.init_pair(5, curses.COLOR_MAGENTA, -1) # Focus / Tags
                curses.init_pair(6, curses.COLOR_BLUE, -1)    # Headers / Category
                curses.init_pair(7, curses.COLOR_WHITE, -1)   # Normal text
            except curses.error:
                pass

        stdscr.timeout(100)  # Wait up to 100ms for user keystrokes (responsive input)
        stdscr.keypad(True)

        last_render_time = 0

        while not self.state.stop_event.is_set():
            # Check user input with immediate response
            try:
                while True:
                    ch = stdscr.getch()
                    if ch == -1:
                        break
                    # 'q', 'Q', ESC, Ctrl-C, Ctrl-D, Ctrl-Q
                    if ch in (
                        ord("q"),
                        ord("Q"),
                        curses.ascii.ESC,
                        curses.ascii.ctrl("c"),
                        curses.ascii.ctrl("d"),
                        curses.ascii.ctrl("q"),
                    ):
                        self.state.stop_event.set()
                        return
            except Exception:
                pass

            if self.state.stop_event.is_set():
                break

            now = time.time()
            if now - last_render_time < UI_REFRESH_INTERVAL_SEC:
                continue
            last_render_time = now

            # Prune dead objects and historical threads
            self.state.prune_dead_objects()
            self.state.prune_historical_threads()

            try:
                height, width = stdscr.getmaxyx()
                if height < MIN_TERMINAL_HEIGHT or width < MIN_TERMINAL_WIDTH:
                    stdscr.clear()
                    warn_msg = "Terminal too small. Resize window!"[:width - 1]
                    stdscr.addstr(
                        0, 0, warn_msg,
                        curses.color_pair(3) if has_color else curses.A_NORMAL,
                    )
                    stdscr.refresh()
                    continue

                stdscr.erase()

                # Top height: configured percentage of height
                top_height = max(8, min(int(height * TOP_PANEL_HEIGHT_RATIO), height - 7))
                left_width = width // 2
                right_width = width - left_width
                bot_height = height - top_height - 1

                # -----------------------------------------------------------------
                # PANEL 1: TOP LEFT - ACTIVE AUDIO OBJECTS
                # -----------------------------------------------------------------
                with self.state.lock:
                    active_objs = list(self.state.objects.values())

                class_order = {"AudioTrack": 1, "AudioRecord": 2, "AudioStream": 3, "AudioMmap": 4}
                active_objs.sort(
                key=lambda o: (
                    class_order.get(o.obj_type, 9),
                    int(o.obj_id) if o.obj_id.isdigit() else 9999,
                )
            )

                title_left = (
                f"── ACTIVE AUDIO OBJECTS (Tracks/Records/Streams) [{len(active_objs)}] ──"
            )
                stdscr.addstr(
                0, 1, title_left[:left_width - 2],
                (curses.color_pair(6) | curses.A_BOLD) if has_color else curses.A_BOLD,
            )

                hdr_left = (
                f"{'CLASS':<6} {'ID/PORT':<9} {'PID/UID':<11} {'USAGE/ATTR':<11} "
                f"{'GAIN/MUTE':<18} {'SERVER FRMS':<18} {'STATE'}"
            )
                stdscr.addstr(1, 1, hdr_left[:left_width - 2], curses.A_UNDERLINE)

                row = 2
                for obj in active_objs:
                    if row >= top_height:
                        break

                    cls_short = obj.obj_type.replace("Audio", "")
                    id_port = f"#{obj.obj_id}" + (f"/P:{obj.port_id}" if obj.port_id else "")
                    pid_uid = f"{obj.pid}/{obj.uid}" if obj.pid > 0 else "-"
                    usg_attr = (
                    f"{obj.usage[:6]}"
                    + (f"|{obj.flags[:4]}" if obj.flags != "0x0" else "")
                )

                    if math.isnan(obj.gain_db) or math.isinf(obj.gain_db) or obj.gain_db <= -90:
                        gain_val_str = "-infdB"
                    else:
                        gain_val_str = f"{obj.gain_db:.0f}dB"

                    if obj.is_muted:
                        gain_mute = f"{gain_val_str} [MUTED:{obj.mute_source[:4]}]"
                        color = curses.color_pair(2) if has_color else curses.A_NORMAL
                    else:
                        gain_mute = f"{gain_val_str} [UNMUTE]"
                        color = (
                        (curses.color_pair(1) if obj.is_active else curses.color_pair(7))
                        if has_color else curses.A_NORMAL
                    )

                    if obj.frame_rate > 0:
                        frms = f"{obj.server_framecount:,} (+{int(obj.frame_rate)}/s)"
                    else:
                        frms = f"{obj.server_framecount:,}"

                    line_str = (
                    f"{cls_short:<6} {id_port:<9} {pid_uid:<11} {usg_attr:<11} "
                    f"{gain_mute:<18} {frms:<18} {obj.state:<8}"
                )
                    stdscr.addstr(row, 1, line_str[:left_width - 2], color)
                    row += 1

                if not active_objs:
                    stdscr.addstr(
                    2, 2, "No active audio objects detected.",
                    curses.color_pair(7) if has_color else curses.A_NORMAL,
                )

                # -----------------------------------------------------------------
                # PANEL 2: TOP RIGHT - AUDIOFLINGER THREADS & BT LATENCY
                # -----------------------------------------------------------------
                with self.state.lock:
                    active_threads = list(self.state.threads.values())

                active_threads.sort(key=lambda t: t.io_handle)

                title_right = f"── AUDIOFLINGER THREADS & BT LATENCY [{len(active_threads)}] ──"
                stdscr.addstr(
                0, left_width + 1, title_right[:right_width - 2],
                (curses.color_pair(6) | curses.A_BOLD) if has_color else curses.A_BOLD,
            )

                row = 1
                for th in active_threads:
                    if row >= top_height - 1:
                        break

                    is_active = not th.standby
                    status_str = "ACTIVE" if is_active else "STANDBY"
                    th_color = (
                    ((curses.color_pair(1) | curses.A_BOLD) if is_active else curses.color_pair(7))
                    if has_color else curses.A_NORMAL
                )
                    prop_color = (
                    (curses.color_pair(1) if is_active else curses.color_pair(7))
                    if has_color else curses.A_NORMAL
                )

                    th_header = (
                    f"Th#{th.io_handle} [{th.thread_type}] {th.name} "
                    f"(TID:{th.tid}) - {status_str}"
                )
                    stdscr.addstr(row, left_width + 1, th_header[:right_width - 2], th_color)
                    row += 1

                    patch_info = f" ({th.patch_id})" if th.patch_id else ""
                    flags_info = f" | {th.flags[:14]}" if th.flags else ""
                    dev_line = (
                    f"  Dev: {th.devices[:18]}{patch_info} | "
                    f"{th.format} {th.sample_rate}Hz {th.channel_count}ch{flags_info}"
                )
                    if row < top_height:
                        stdscr.addstr(row, left_width + 1, dev_line[:right_width - 2], prop_color)
                        row += 1

                    bt_str = (
                    f"BT Latency: [{th.bt_current_mode}] "
                    f"(Allowed: {','.join(th.bt_supported_modes)})"
                )
                    if has_color:
                        if is_active:
                            lat_color = (
                                (curses.color_pair(4) | curses.A_BOLD)
                                if th.bt_current_mode == "LOW" else curses.color_pair(1)
                            )
                        else:
                            lat_color = (
                                curses.color_pair(4)
                                if th.bt_current_mode == "LOW" else curses.color_pair(7)
                            )
                    else:
                        lat_color = curses.A_NORMAL

                    frm_str = (
                    f"  Written: {th.frames_written:,} (+{int(th.frame_rate)}/s) | {bt_str}"
                )
                    if row < top_height:
                        stdscr.addstr(row, left_width + 1, frm_str[:right_width - 2], lat_color)
                        row += 1

                if not active_threads:
                    stdscr.addstr(
                    2, left_width + 2, "No active AudioFlinger threads.",
                    curses.color_pair(7) if has_color else curses.A_NORMAL,
                )

                # Draw vertical divider between top panels
                for y in range(top_height):
                    stdscr.addch(y, left_width, curses.ACS_VLINE)

                # Draw horizontal divider above bottom panel
                div_str = "─" * (width - 1)
                stdscr.addstr(
                top_height, 0, div_str[:width - 1],
                curses.color_pair(6) if has_color else curses.A_NORMAL,
            )

                # -----------------------------------------------------------------
                # PANEL 3: BOTTOM - ROLLING EVENT LOG
                # -----------------------------------------------------------------
                title_bot = (
                "── ROLLING EVENT LOG (Logcat, MediaMetrics, AudioFlinger, "
                "AudioService, AAudio, BT) ──"
            )
                stdscr.addstr(
                top_height, 2, title_bot[:width - 4],
                (curses.color_pair(6) | curses.A_BOLD) if has_color else curses.A_BOLD,
            )

                with self.state.lock:
                    events_snapshot = list(self.state.event_log)

                max_events_to_show = bot_height - 1
                events_to_show = (
                    events_snapshot[-max_events_to_show:]
                    if len(events_snapshot) > max_events_to_show else events_snapshot
                )

                log_row = top_height + 1
                for evt in events_to_show:
                    if log_row >= height - 1:
                        break

                    color = curses.color_pair(7) if has_color else curses.A_NORMAL
                    if has_color:
                        if evt.level == "SUCCESS":
                            color = curses.color_pair(1)
                        elif evt.level == "WARN":
                            color = curses.color_pair(2)
                        elif evt.level == "ERROR":
                            color = curses.color_pair(3)
                        elif evt.level == "HIGHLIGHT":
                            color = curses.color_pair(4)
                        elif evt.level == "MUTED":
                            color = curses.color_pair(2) | curses.A_BOLD

                    evt_line = (
                    f"[{evt.timestamp}] [{evt.category:^9}] "
                    f"[{evt.tag[:16]:<16}] {evt.message}"
                )
                    stdscr.addstr(log_row, 1, evt_line[:width - 2], color)
                    log_row += 1

                status_text = (
                f" Device: {self.state.serial or 'default'} | "
                f"Poll: {self.state.poll_interval}s | "
                f"Events: {self.state.total_events_processed} | "
                f"Active Objs: {len(active_objs)} | Press 'q' or Ctrl-C to exit "
            )
                stdscr.addstr(height - 1, 0, status_text[:width - 1], curses.A_REVERSE)

                stdscr.refresh()
            except curses.error:
                pass


# -----------------------------------------------------------------------------
# CONSOLE DISPLAY (STREAMING NON-CURSES MODE)
# -----------------------------------------------------------------------------

class ConsoleDisplay:
    def __init__(self, state: AudioMonitorState):
        self.state = state
        self.last_seq_id = 0

    def run(self):
        print(
            f"=== Audio Monitor Started on {self.state.serial or 'default device'} "
            f"(Press 'q' + Enter or Ctrl-C to stop) ==="
        )

        def stdin_listener():
            try:
                while not self.state.stop_event.is_set():
                    line = sys.stdin.readline()
                    if not line:
                        break
                    if line.strip().lower() in ("q", "quit", "exit"):
                        self.state.stop_event.set()
                        break
            except Exception:
                pass

        if sys.stdin.isatty():
            t = threading.Thread(target=stdin_listener, daemon=True)
            t.start()

        while not self.state.stop_event.is_set():
            with self.state.lock:
                new_events = [e for e in self.state.event_log if e.seq_id > self.last_seq_id]
                if new_events:
                    self.last_seq_id = new_events[-1].seq_id

            for evt in new_events:
                print(str(evt))

            self.state.stop_event.wait(self.state.poll_interval)


# -----------------------------------------------------------------------------
# EXIT SUMMARY PRINTER
# -----------------------------------------------------------------------------

def print_session_summary(state: AudioMonitorState, output_file=None):
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    duration_s = time.time() - state.start_time
    dur_str = str(datetime.timedelta(seconds=int(duration_s)))

    lines = []
    lines.append("\n" + "=" * 80)
    lines.append("                 AUDIO MONITOR SESSION SUMMARY REPORT")
    lines.append("=" * 80)
    lines.append(f"Timestamp:       {now_str}")
    lines.append(f"Target Device:   {state.serial or 'default'}")
    lines.append(f"Total Duration:  {dur_str} ({duration_s:.1f}s)")
    lines.append(f"Total Events:    {state.total_events_processed}")
    lines.append("-" * 80)

    # 1. Client Activity Summary Table: <PID, UID>
    lines.append("\n" + "─" * 80)
    lines.append("1. CLIENT AUDIO ACTIVITY SUMMARY (<PID, UID>)")
    lines.append("─" * 80)
    hdr = (
        f"{'CLIENT (PID/UID)':<18} {'PACKAGE / APP NAME':<26} "
        f"{'TRACKS/STREAMS':<16} {'USAGES RECORDED':<20}"
    )
    lines.append(hdr)
    lines.append("-" * 80)

    with state.lock:
        clients_list = list(state.clients.values())
        all_objects = list(state.historical_objects.values())
        all_threads = list(state.historical_threads.values())

    clients_list.sort(key=lambda c: (c.uid, c.pid))
    for c in clients_list:
        pid_uid = f"{c.pid}/{c.uid}"
        pkg = c.package_name or "unknown"
        counts = f"Trk:{c.tracks_count} Rec:{c.records_count} Strm:{c.streams_count}"
        usgs = ", ".join(sorted(c.usages)) if c.usages else "NONE"
        lines.append(f"{pid_uid:<18} {pkg[:25]:<26} {counts:<16} {usgs}")
        if c.flags:
            lines.append(f"  └─ Flags: {', '.join(sorted(c.flags))}")
        if c.content_types:
            lines.append(f"  └─ ContentTypes: {', '.join(sorted(c.content_types))}")

    if not clients_list:
        lines.append("No active audio client sessions recorded.")

    # 2. Audio Object Lifecycle History
    lines.append("\n" + "─" * 80)
    lines.append(f"2. AUDIO OBJECT LIFECYCLE HISTORY [{len(all_objects)} OBJECTS]")
    lines.append("─" * 80)
    all_objects.sort(key=lambda o: o.first_seen)
    for obj in all_objects:
        pid_uid = f"{obj.pid}/{obj.uid}" if obj.pid > 0 else "system"
        lines.append(
            f"• [{obj.obj_type}] {obj.key} (Port:{obj.port_id or 'N/A'}, "
            f"Session:{obj.session_id or 'N/A'}, Client:{pid_uid} {obj.package_name})"
        )
        lines.append(
            f"   Attributes: Usage={obj.usage}, CT={obj.content_type}, Flags={obj.flags}, "
            f"Format={obj.format} {obj.sample_rate}Hz {obj.channel_count}ch"
        )
        gain_str = (
            "-infdB"
            if math.isnan(obj.gain_db) or math.isinf(obj.gain_db) or obj.gain_db <= -90
            else f"{obj.gain_db:.1f}dB"
        )
        lines.append(
            f"   Final State: {obj.state} | FrameCount: {obj.server_framecount:,} "
            f"(Hex: 0x{obj.server_framecount_hex}) | Gain: {gain_str} | "
            f"Muted: {obj.is_muted} ({obj.mute_source})"
        )
        if obj.history:
            lines.append("   Event Timeline:")
            for h in obj.history[-8:]:
                lines.append(f"     └─ [{h['time']}] {h['event']:<14} {h['details']}")

    # 3. AudioFlinger Threads & Bluetooth Latency Summary
    lines.append("\n" + "─" * 80)
    lines.append(f"3. AUDIOFLINGER THREADS & BLUETOOTH SINK LATENCY [{len(all_threads)} THREADS]")
    lines.append("─" * 80)
    all_threads.sort(key=lambda t: t.io_handle)
    for th in all_threads:
        lines.append(
            f"• Thread #{th.io_handle} [{th.thread_type}] {th.name} (TID: {th.tid}) | "
            f"Final Written Frames: {th.frames_written:,}"
        )
        lines.append(
            f"   Device/Sink: {th.devices} ({th.patch_id or 'No Patch'}) | Flags: {th.flags}"
        )
        lines.append(
            f"   Bluetooth Latency: Mode={th.bt_current_mode} | "
            f"Supported Sink Modes=[{', '.join(th.bt_supported_modes)}] | "
            f"Latency Enabled={th.bt_latency_enabled}"
        )

    lines.append("\n" + "=" * 80)
    lines.append("End of Audio Monitor Session Report.")
    lines.append("=" * 80 + "\n")

    summary_text = "\n".join(lines)
    print(summary_text)

    if output_file:
        try:
            with open(output_file, "w") as f:
                f.write(summary_text)
            print(f"Summary report saved to {output_file}")
        except Exception as e:
            print(f"Failed to write summary to {output_file}: {e}")


# -----------------------------------------------------------------------------
# MAIN APPLICATION CONTROLLER
# -----------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description=(
            "audio_monitor.py - Advanced Android Audio Subsystem & Bluetooth "
            "Latency Monitor via ADB."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Overview & Architecture:
  audio_monitor.py operates 6 concurrent asynchronous background threads to observe Android audio:
  1. LogcatWorker: Reads streaming logcat with lookback for tags
     (AudioTrack, AudioRecord, AudioFlinger, AAudio, BT HAL).
  2. MediaMetricsWorker: Polls 'dumpsys media.metrics' for audio.track.*,
     audio.record.*, audio.thread.*, audio.stream.*.
  3. AudioFlingerWorker: Polls 'dumpsys media.audio_flinger' for threads,
     tracks, server framecounts, and BT latency modes.
  4. AudioServiceWorker: Polls 'dumpsys audio' for PlaybackActivityMonitor,
     player muting states, and focus changes.
  5. AAudioServiceWorker: Polls 'dumpsys media.aaudio' / 'aaudioservice' for
     low-latency MMAP streams and endpoints.
  6. BluetoothManagerWorker: Polls 'dumpsys bluetooth_manager' for A2DP
     service state, offload status, and AVRCP events.

Interpreting Curses Display Panels:
  • Top Left Panel - ACTIVE AUDIO OBJECTS:
    - CLASS: AudioTrack (Track), AudioRecord (Record), AudioStream/AudioMmap (Stream).
    - ID/PORT: Track ID and Android AudioPort ID (e.g. #78/P:75).
    - PID/UID: Process ID and User ID owning the audio object.
    - USAGE/ATTR: AudioAttributes usage (MEDIA, ASSIST, GAME, VOICE_COMM) and Output Flags.
    - GAIN/MUTE: Current stream gain in dB (e.g. -24dB, -infdB) and Muting
      source (opControlAudio, streamVolume, etc.).
    - SERVER FRMS: Decimal server framecount and playback rate (+frames/sec).
    - STATE: Lifecycle state (ACTIVE, PAUSED, IDLE, STARTED, STOPPED).
      Dead objects are pruned immediately.

  • Top Right Panel - AUDIOFLINGER THREADS & BT LATENCY:
    - Th#<ID>: Thread handle, category (MIXER, RECORD, MMAP), HAL thread name,
      thread TID, and STANDBY state.
    - Dev: Active sink output/input device (SPEAKER, BLUETOOTH_A2DP, etc.) and patch ID.
    - Format/Rate: Sample format (PCM_16_BIT, PCM_FLOAT), sample rate in Hz, and channel count.
    - Written: Cumulative frames written to HAL and frame processing rate (+frames/sec).
    - BT Latency: Active sink latency mode ([FREE], [LOW],
      [DYNAMIC_SPATIAL_AUDIO_*]) and allowed modes.

  • Bottom Panel - ROLLING EVENT LOG:
    - Color-coded chronological stream of subsystem events (Logcat,
      MediaMetrics, AudioFlinger, AudioService, BT).

Exit Summary Report:
  - On Ctrl-C, aggregates activity per unique client <PID, UID> with package
    name, usages, flags, and full object timelines.

Examples:
  ./audio_monitor.py
  ./audio_monitor.py -s localhost:38219
  ./audio_monitor.py --interval 1.0 --no-curses
  ./audio_monitor.py -s localhost:38219 -o /tmp/audio_summary.txt
        """,
    )
    parser.add_argument("-s", "--serial", help="ADB device serial number (e.g. localhost:38219)")
    parser.add_argument(
        "-i", "--interval", type=float, default=1.0,
        help="Poll interval in seconds (default: 1.0)"
    )
    parser.add_argument(
        "-l", "--lookback", type=float, default=2.0,
        help="Lookback window in seconds for logcat (default: 2.0)"
    )
    parser.add_argument(
        "--no-curses", action="store_true",
        help="Disable curses UI and use streaming console output"
    )
    parser.add_argument(
        "-o", "--output", help="File path to save the session summary report upon exit"
    )
    args = parser.parse_args()

    state = AudioMonitorState(
        serial=args.serial, poll_interval=args.interval, lookback=args.lookback
    )

    logcat_worker = LogcatWorker(state)
    workers = [
        logcat_worker,
        MediaMetricsWorker(state),
        AudioFlingerWorker(state),
        AudioServiceWorker(state),
        AAudioServiceWorker(state),
        BluetoothManagerWorker(state),
    ]

    def sig_handler(sig, frame):
        state.stop_event.set()
        logcat_worker.stop()

    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    for w in workers:
        w.start()

    state.add_event(
        "SYSTEM", "Init",
        f"All 6 monitor threads started (Poll: {args.interval}s, Lookback: {args.lookback}s)",
        "SUCCESS"
    )

    try:
        if args.no_curses or not sys.stdout.isatty():
            console = ConsoleDisplay(state)
            console.run()
        else:
            display = CursesDisplay(state)
            curses.wrapper(display.render)
    except KeyboardInterrupt:
        state.stop_event.set()
        logcat_worker.stop()
    finally:
        state.stop_event.set()
        logcat_worker.stop()
        for w in workers:
            w.join(timeout=1.0)
        print_session_summary(state, output_file=args.output)


if __name__ == "__main__":
    main()
