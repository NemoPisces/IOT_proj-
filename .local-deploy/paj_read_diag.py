from machine import Pin, I2C
import time
i = I2C(0, scl=Pin(9), sda=Pin(8), freq=100000)
print("I2C_SCAN", [hex(a) for a in i.scan()])
if 0x73 in i.scan():
    print("ID_BEFORE", [hex(i.readfrom_mem(0x73, r, 1)[0]) for r in (0, 1)])
    i.writeto_mem(0x73, 0xEF, bytes([0]))
    time.sleep_ms(10)
    i.writeto_mem(0x73, 0xEF, bytes([0]))
    time.sleep_ms(50)
    print("ID_BANK0", [hex(i.readfrom_mem(0x73, r, 1)[0]) for r in (0, 1)])
print("PAJ_DIAGNOSTIC_DONE_NO_ACTUATOR_COMMANDS")
