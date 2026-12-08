"""Asynchronous verified-TLS MQTT bridge; GPIO remains owned by the main task."""
import asyncio
import time
import json
import os
import binascii
import ssl
import network
from mqtt_as import MQTTClient, config as defaults
from command_policy import validate, ReplayGuard


def unix_time():
    if time.gmtime()[0] < 2026:
        return None
    return int(time.time()) + (946684800 if time.gmtime(0)[0] == 2000 else 0)


def timestamp():
    if unix_time() is None:
        return None
    t = time.gmtime()
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % t[:6]


class LocalFriendlyClient(MQTTClient):
    # Pin to the vendored driver version: broker failures must not disconnect Wi-Fi/Web.
    async def wifi_connect(self, quick=False):
        if self._sta_if.isconnected():
            return
        await super().wifi_connect(quick)

    async def _keep_connected(self):
        backoff = 1
        while self._has_connected:
            if self.isconnected():
                backoff = 1
                await asyncio.sleep(1)
                continue
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30)
            try:
                await self.wifi_connect()
                await self.connect()
            except OSError:
                self._close()
                self._in_connect = False
                self._isconnected = False


class Bridge:
    def __init__(self, cfg, snapshot, execute):
        self.cfg, self.snapshot, self.execute = cfg, snapshot, execute
        self.boot_id = binascii.hexlify(os.urandom(12)).decode()
        self.sequence = 0
        self.client = None
        self.queue = []
        self.dropped = 0
        self.replay = ReplayGuard()
        self.prefix = "lab/devices/" + cfg.DEVICE_ID

    def envelope(self, kind, payload, source="system", cid=None, result="success"):
        self.sequence += 1
        eid = self.boot_id + "-" + str(self.sequence)
        return {"schema_version": 1, "event_id": eid, "boot_id": self.boot_id,
                "sequence": self.sequence, "device_id": self.cfg.DEVICE_ID,
                "source": source, "simulated": False, "device_timestamp": timestamp(),
                "event_type": kind, "result": result, "correlation_id": cid or eid,
                "payload": payload}

    def emit(self, kind, fields, source="system", cid=None, result="success"):
        event = self.envelope(kind, fields, source, cid, result)
        print("IOT_EVENT " + json.dumps(event))
        if len(self.queue) >= 32:
            self.queue.pop(0)
            self.dropped += 1
        self.queue.append(event)

    async def publish(self, suffix, kind, payload, source="system", cid=None, retain=False):
        await self.client.publish(self.prefix + "/" + suffix,
                                  json.dumps(self.envelope(kind, payload, source, cid)), qos=1, retain=retain)

    async def on_up(self):
        while True:
            await self.client.up.wait()
            self.client.up.clear()
            await self.client.subscribe(self.prefix + "/commands", 1)
            await self.publish("status", "availability", {"status": "ONLINE", "boot_id": self.boot_id}, retain=True)
            await self.publish("state", "state", self.snapshot(), retain=True)

    async def messages(self):
        async for topic, raw, retained in self.client.queue:
            if topic.decode() != self.prefix + "/commands":
                continue
            cid = None
            try:
                command = validate(raw, retained, self.boot_id, unix_time())
                cid = command["command_id"]
                if not self.replay.accept(cid):
                    self.emit("command_duplicate", {}, "mqtt", cid, "ignored")
                    continue
                self.execute(command)
                self.emit("command_executed", {"action": command["action"], "actor_id": command["actor_id"]}, "mqtt", cid)
                await self.publish("state", "state", self.snapshot(), "mqtt", cid, True)
            except (ValueError, TypeError, KeyError):
                self.emit("command_rejected", {"reason": "invalid_expired_duplicate_or_policy"}, "mqtt", cid, "rejected")

    async def reporter(self):
        last = 0
        while True:
            if self.client.isconnected():
                if self.queue:
                    # Preserve original timestamps and IDs for buffered events.
                    await self.client.publish(self.prefix + "/events", json.dumps(self.queue.pop(0)), qos=1)
                    await self.publish("state", "state", self.snapshot(), retain=True)
                if time.ticks_diff(time.ticks_ms(), last) >= 10000:
                    last = time.ticks_ms()
                    import gc
                    await self.publish("status", "heartbeat", {"status": "ONLINE", "boot_id": self.boot_id,
                        "uptime_ms": time.ticks_ms(), "free_heap_bytes": gc.mem_free(),
                        "dropped_events": self.dropped, "dropped_commands": self.client.queue.discards}, retain=True)
                    await self.publish("telemetry", "health", self.snapshot())
            await asyncio.sleep_ms(100)

    async def run(self):
        # Wi-Fi can work before a valid RTC; TLS/remote control remains fail-closed.
        sta = network.WLAN(network.STA_IF)
        sta.active(True)
        retry = 0
        while not sta.isconnected() or unix_time() is None:
            if not sta.isconnected() and retry % 15 == 0:
                try:
                    sta.connect(self.cfg.SSID, self.cfg.PASSWORD)
                except OSError:
                    pass
            if retry % 30 == 0:
                print("MQTT waiting for Wi-Fi and valid UTC RTC; local controls remain active")
            retry += 1
            await asyncio.sleep(1)
        with open(self.cfg.MQTT_CA_FILE, "rb") as f:
            ca = f.read()
        cfg = defaults.copy()
        cfg.update(server=self.cfg.MQTT_HOST, port=self.cfg.MQTT_PORT,
                   client_id=self.cfg.DEVICE_ID, user=self.cfg.MQTT_USERNAME,
                   password=self.cfg.MQTT_PASSWORD, ssid=self.cfg.SSID, wifi_pw=self.cfg.PASSWORD,
                   ssl=True, ssl_params={"cert_reqs": ssl.CERT_REQUIRED, "cadata": ca,
                   "server_hostname": self.cfg.MQTT_SERVER_NAME, "do_handshake": False},
                   keepalive=20, response_time=3, queue_len=8, clean=True, clean_init=True)
        will = self.envelope("availability", {"status": "OFFLINE", "reason": "connection_lost"})
        will["device_timestamp"] = None
        cfg["will"] = (self.prefix + "/status", json.dumps(will), True, 1)
        self.client = LocalFriendlyClient(cfg)
        asyncio.create_task(self.on_up())
        asyncio.create_task(self.messages())
        backoff = 1
        while True:
            try:
                await self.client.connect()
                break
            except OSError:
                print("MQTT connect failed; retrying with TLS verification enabled")
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30)
        await self.reporter()
