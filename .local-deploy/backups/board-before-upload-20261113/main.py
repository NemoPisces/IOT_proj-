# ESP32-S3 / MicroPython 1.29 - 2 Fans + PAJ Gesture + HC-SR501 PIR Light
# Integration version: asynchronous Web / Gesture / PIR / verified TLS MQTT
# Local HTTP uses a client IP allowlist; token removed by explicit operator request.
# Disconnect mains / high-power loads while wiring or diagnosing relays.
from machine import Pin, I2C
import network
import socket
import time
import gc
import json
import asyncio
import config
from mqtt_bridge import Bridge
from web_ui import HTML

bridge = None
_command_cid = None
_command_actor = None

# Fill in locally before running. Do not share passwords in chat.
# Wi-Fi credentials are stored only in local config.py.
# Wi-Fi credentials are stored only in local config.py.

# PAJ7620U2: SDA=GPIO8, SCL=GPIO9, VCC=3V3, GND=GND.
GESTURE_SDA = 8
GESTURE_SCL = 9
GESTURE_ADDR = 0x73
GESTURE_COOLDOWN_MS = 650

# Pins retained from the previous project.
FAN1_GPIO = 7
FAN2_GPIO = 6

# PIR (HC-SR501) and motion light SSR. Confirm SSR is high-trigger before use.
PIR_GPIO = 4
LIGHT_GPIO = 5
LIGHT_ACTIVE = config.LIGHT_ACTIVE
LIGHT_AUTO_OFF_SECONDS = config.LIGHT_AUTO_OFF_SECONDS
PIR_HIGH_CONFIRM_MS = config.PIR_HIGH_CONFIRM_MS
PIR_REARM_AFTER_OFF_MS = config.PIR_REARM_AFTER_OFF_MS
PIR_WARMUP_SECONDS = config.PIR_WARMUP_SECONDS

# Relay logic: 1 = active HIGH, 0 = active LOW.
# Change only if a relay test confirms its triggering level.
FAN1_ACTIVE = config.FAN1_ACTIVE
FAN2_ACTIVE = config.FAN2_ACTIVE

# Start outputs in OFF state; avoid active glitches where possible.
fan_pins = [
    Pin(FAN1_GPIO, Pin.OUT, value=1 - FAN1_ACTIVE),
    Pin(FAN2_GPIO, Pin.OUT, value=1 - FAN2_ACTIVE),
]
active_levels = [FAN1_ACTIVE, FAN2_ACTIVE]
fan_states = [False, False]


# Light starts OFF. Leave power-load connections untouched during code testing.
light_pin = Pin(LIGHT_GPIO, Pin.OUT, value=1 - LIGHT_ACTIVE)
pir_pin = Pin(PIR_GPIO, Pin.IN)
light_state = False
light_mode = "auto"  # auto / manual
motion_detected = False
pir_last_value = 0
pir_warmup_started_ms = time.ticks_ms()
pir_low_started_ms = None
pir_high_started_ms = None
light_last_off_ms = None


def event(kind, **fields):
    source = fields.pop("source", "system")
    fields["uptime_ms"] = time.ticks_ms()
    if source == "mqtt":
        fields["actor_id"] = _command_actor
    if bridge is not None:
        bridge.emit(kind, fields, source, _command_cid if source == "mqtt" else None)



def set_light(on, source="system"):
    global light_state, light_last_off_ms
    on = bool(on)
    light_pin.value(LIGHT_ACTIVE if on else (1 - LIGHT_ACTIVE))
    if on != light_state:
        light_state = on
        if not on:
            light_last_off_ms = time.ticks_ms()
        print("Motion Light: {} (GPIO5={})".format("ON" if on else "OFF", light_pin.value()))
        event("light_control", action="ON" if on else "OFF", source=source)
    return light_state


def change_light_mode(mode, source="web"):
    global light_mode, pir_low_started_ms
    if mode not in ("auto", "manual"):
        return False
    light_mode = mode
    pir_low_started_ms = None
    event("light_mode", mode=mode, source=source)
    if mode == "auto":
        # If PIR already sees motion, turn on immediately; otherwise keep
        # the light off until the next real motion event.
        set_light(motion_detected, source="pir")
    return True


def poll_pir():
    global motion_detected, pir_last_value, pir_low_started_ms, pir_high_started_ms
    now = time.ticks_ms()
    if time.ticks_diff(now, pir_warmup_started_ms) < PIR_WARMUP_SECONDS * 1000:
        return

    state = pir_pin.value()
    if state != pir_last_value:
        pir_last_value = state
        motion_detected = bool(state)
        print("PIR GPIO{} = {}".format(PIR_GPIO, state))
        event("motion_detected" if state else "motion_cleared",
              sensor="HC-SR501", source="pir")
        if state:
            pir_high_started_ms = now
            pir_low_started_ms = None
        else:
            pir_high_started_ms = None
            pir_low_started_ms = now

    if light_mode != "auto":
        return

    if state:
        if pir_high_started_ms is None:
            pir_high_started_ms = now
        high_confirmed = (time.ticks_diff(now, pir_high_started_ms)
                          >= PIR_HIGH_CONFIRM_MS)
        rearmed = (light_last_off_ms is None or
                   time.ticks_diff(now, light_last_off_ms)
                   >= PIR_REARM_AFTER_OFF_MS)
        if high_confirmed and rearmed:
            set_light(True, source="pir")
    elif light_state:
        if pir_low_started_ms is None:
            pir_low_started_ms = now
        if time.ticks_diff(now, pir_low_started_ms) >= LIGHT_AUTO_OFF_SECONDS * 1000:
            set_light(False, source="pir")


def set_fan(index, on, source="system"):
    if index not in (0, 1):
        return False
    pin = fan_pins[index]
    active = active_levels[index]
    pin.value(active if on else 1 - active)
    changed = fan_states[index] != bool(on)
    fan_states[index] = bool(on)
    event("fan_control", fan=index + 1, on=bool(on), changed=changed, source=source)
    print("Fan {}: {} (GPIO{}={})".format(
        index + 1, "ON" if on else "OFF",
        FAN1_GPIO if index == 0 else FAN2_GPIO, pin.value()))
    return True


def set_all(on, source="system"):
    set_fan(0, on, source)
    set_fan(1, on, source)



# Gesture conventions:
# LEFT  = select Fan 1; RIGHT = select Fan 2
# UP    = turn selected fan ON; DOWN = turn selected fan OFF
# NEAR  = ALL ON; FAR = ALL OFF
selected_fan = 0
last_gesture = "NONE"
sensor_ok = False
i2c = None
last_gesture_ms = 0
gesture_armed = True

# PAJ7620U2 initialization registers from the original Smart Home project.
PAJ_INIT = [
    (0xEF,0x00),(0x37,0x07),(0x38,0x17),(0x39,0x06),(0x42,0x01),
    (0x46,0x2D),(0x47,0x0F),(0x48,0x3C),(0x49,0x00),(0x4A,0x1E),
    (0x4C,0x20),(0x51,0x10),(0x5E,0x10),(0x60,0x27),(0x80,0x42),
    (0x81,0x44),(0x82,0x04),(0x8B,0x01),(0x90,0x06),(0x95,0x0A),
    (0x96,0x0C),(0x97,0x05),(0x9A,0x14),(0x9C,0x3F),(0xA5,0x19),
    (0xCC,0x19),(0xCD,0x0B),(0xCE,0x13),(0xCF,0x64),(0xD0,0x21),
    (0xEF,0x01),(0x02,0x0F),(0x03,0x10),(0x04,0x02),(0x25,0x01),
    (0x27,0x39),(0x28,0x7F),(0x29,0x08),(0x3E,0xFF),(0x5E,0x3D),
    (0x65,0x96),(0x67,0x97),(0x69,0xCD),(0x6A,0x01),(0x6D,0x2C),
    (0x6E,0x01),(0x72,0x01),(0x73,0x35),(0x77,0x01),(0xEF,0x00),
]

G_UP, G_DOWN, G_RIGHT, G_LEFT, G_NEAR, G_FAR = 1, 2, 4, 8, 16, 32


def gesture_init():
    global i2c, sensor_ok
    try:
        i2c = I2C(0, scl=Pin(GESTURE_SCL), sda=Pin(GESTURE_SDA), freq=100000)
        if GESTURE_ADDR not in i2c.scan():
            print("PAJ7620U2 not detected; web controls remain available")
            sensor_ok = False
            return
        # Select bank 0 twice to wake a sensor left in another bank after reset.
        i2c.writeto_mem(GESTURE_ADDR, 0xEF, b'\x00')
        time.sleep_ms(10)
        i2c.writeto_mem(GESTURE_ADDR, 0xEF, b'\x00')
        time.sleep_ms(50)
        if (i2c.readfrom_mem(GESTURE_ADDR, 0x01, 1)[0] != 0x76 or
                i2c.readfrom_mem(GESTURE_ADDR, 0x00, 1)[0] != 0x20):
            print("PAJ7620U2 ID mismatch; web controls remain available")
            sensor_ok = False
            return
        for reg, value in PAJ_INIT:
            i2c.writeto_mem(GESTURE_ADDR, reg, bytes([value]))
            time.sleep_ms(2)
        sensor_ok = True
        print("PAJ7620U2 READY (SDA=GPIO8, SCL=GPIO9)")
    except Exception as e:
        sensor_ok = False
        print("Gesture sensor init failed:", e)


def poll_gesture():
    global last_gesture_ms, last_gesture, selected_fan, gesture_armed, sensor_ok
    if not sensor_ok:
        return
    try:
        low = i2c.readfrom_mem(GESTURE_ADDR, 0x43, 1)[0]
        high = i2c.readfrom_mem(GESTURE_ADDR, 0x44, 1)[0]
        g = (high << 8) | low
    except Exception as e:
        sensor_ok = False
        print("Gesture sensor read failed:", e)
        return

    # Require a return to neutral between recognized gestures.
    if g == 0:
        gesture_armed = True
        return
    now = time.ticks_ms()
    if not gesture_armed or time.ticks_diff(now, last_gesture_ms) < GESTURE_COOLDOWN_MS:
        return

    names = {G_LEFT:"LEFT", G_RIGHT:"RIGHT", G_UP:"UP", G_DOWN:"DOWN",
             G_NEAR:"NEAR", G_FAR:"FAR"}
    name = names.get(g)
    if not name:
        return
    gesture_armed = False
    last_gesture_ms = now
    last_gesture = name
    event("gesture", gesture=name, source="gesture")
    if g == G_LEFT:
        selected_fan = 0
    elif g == G_RIGHT:
        selected_fan = 1
    elif g == G_UP:
        set_fan(selected_fan, True, "gesture")
    elif g == G_DOWN:
        set_fan(selected_fan, False, "gesture")
    elif g == G_NEAR:
        set_all(True, "gesture")
    elif g == G_FAR:
        set_all(False, "gesture")
    print("GESTURE: {} | Selected: Fan {}".format(name, selected_fan + 1))


def snapshot():
    return {"fans": fan_states[:], "selected": selected_fan + 1, "gesture": last_gesture,
            "sensor": sensor_ok, "motion": motion_detected, "light": light_state,
            "light_mode": light_mode, "state_basis": "gpio_output_not_physical_feedback",
            "pir_warmup": time.ticks_diff(time.ticks_ms(), pir_warmup_started_ms) < PIR_WARMUP_SECONDS * 1000}


def execute(command):
    global _command_cid, _command_actor
    _command_cid, _command_actor = command["command_id"], command["actor_id"]
    try:
        action = command["action"]
        if action == "set_fan":
            set_fan(command["fan"] - 1, command["on"], "mqtt")
        elif action == "set_all":
            set_all(command["on"], "mqtt")
        elif action == "set_light_mode":
            change_light_mode(command["mode"], "mqtt")
        elif action == "set_light":
            if light_mode != "manual":
                raise ValueError("manual_mode_required")
            set_light(command["on"], "mqtt")
        else:
            raise ValueError("unsupported_action")
    finally:
        _command_cid = _command_actor = None


async def read_headers(reader):
    data = b""
    while b"\r\n\r\n" not in data:
        block = await reader.read(512)
        if not block:
            raise ValueError("incomplete_http")
        data += block
        if len(data) > 4096:
            raise ValueError("http_too_large")
    return data.split(b"\r\n\r\n", 1)[0].decode()


async def http_client(reader, writer):
    status, body, mime = "200 OK", "OK", "text/plain; charset=utf-8"
    try:
        headers = (await asyncio.wait_for(read_headers(reader), 2)).split("\r\n")
        method, path, version = headers[0].split(" ")
        peer = writer.get_extra_info("peername")[0]
        values = {}
        for line in headers[1:]:
            key, value = line.split(":", 1)
            values[key.lower()] = value.strip()
        if method == "GET" and path == "/":
            body, mime = HTML, "text/html; charset=utf-8"
        elif peer not in config.WEB_ALLOWED_CLIENTS:
            status, body = "403 Forbidden", "Allowed local client required"
        elif method == "GET" and path == "/status":
            body, mime = json.dumps(snapshot()), "application/json"
        elif method != "POST":
            status, body = "405 Method Not Allowed", "Use POST for control"
        elif path in ("/all/on", "/all/off"):
            set_all(path.endswith("/on"), "web")
        elif path in ("/fan/1/on", "/fan/1/off", "/fan/2/on", "/fan/2/off"):
            set_fan(int(path.split("/")[2]) - 1, path.endswith("/on"), "web")
        elif path in ("/light/mode/auto", "/light/mode/manual"):
            change_light_mode(path.rsplit("/", 1)[1], "web")
        elif path in ("/light/on", "/light/off"):
            if light_mode != "manual":
                status, body = "409 Conflict", "Choose MANUAL first"
            else:
                set_light(path.endswith("/on"), "web")
        else:
            status, body = "404 Not Found", "Not found"
        encoded = body.encode()
        writer.write(("HTTP/1.1 " + status + "\r\nContent-Type: " + mime +
                      "\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: " +
                      str(len(encoded)) + "\r\n\r\n").encode() + encoded)
        await asyncio.wait_for(writer.drain(), 2)
    except (OSError, ValueError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def poll_hardware():
    while True:
        poll_gesture()
        poll_pir()
        await asyncio.sleep_ms(20)


async def monitor_network_task():
    try:
        await bridge.run()
    except Exception as exc:
        # A TLS/config error must never terminate local GPIO polling or HTTP.
        print("MQTT task stopped:", type(exc).__name__, "- local controls remain active")


async def run():
    global bridge
    bridge = Bridge(config, snapshot, execute)
    set_all(False, "startup")
    set_light(False, "startup")
    gesture_init()
    asyncio.create_task(poll_hardware())
    asyncio.create_task(monitor_network_task())
    server = await asyncio.start_server(http_client, "0.0.0.0", 80)
    try:
        last_ip = None
        while True:
            sta = network.WLAN(network.STA_IF)
            if sta.isconnected() and sta.ifconfig()[0] != last_ip:
                last_ip = sta.ifconfig()[0]
                print("WEB UI READY - http://" + last_ip)
            gc.collect()
            await asyncio.sleep(2)
    finally:
        server.close()
        set_all(False, "shutdown")
        set_light(False, "shutdown")
        if bridge.client:
            bridge.client.close()


if __name__ == "__main__":
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        print("Stopped")
    finally:
        set_all(False, "shutdown")
        set_light(False, "shutdown")

