"""Print current UTC for manual use in the board REPL; never touches the board."""
from datetime import datetime, timezone

now = datetime.now(timezone.utc)
value = (now.year, now.month, now.day, now.weekday(), now.hour, now.minute, now.second, 0)
print("import machine; machine.RTC().datetime(" + repr(value) + ")")
