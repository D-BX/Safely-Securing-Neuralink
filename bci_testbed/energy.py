"""Radio and CPU energy accounting for the implant side.

Constants are nRF52840-class figures at 0 dBm on 1 Mbps BLE, which is the
usual reference part for a low-power medical radio. They are order-of-
magnitude correct, not a datasheet reproduction -- the comparisons in this
project are all v0-versus-v1 ratios on the same model, so a constant-factor
error in the absolute numbers cancels out. Absolute mJ/min figures should be
read as "modelled", never as measured hardware.
"""

SUPPLY_V = 3.0
I_TX_A = 6.0e-3        # radio transmitting
I_RX_A = 5.4e-3        # radio receiving
I_CPU_A = 3.3e-3       # MCU awake, crypto or frame handling
I_SLEEP_A = 1.5e-6     # system idle between connection events

BITRATE_BPS = 1_000_000
US_PER_BYTE = 8.0                 # 8 bits at 1 Mbps
PHY_OVERHEAD_BYTES = 10           # preamble + access address + header + CRC
IFS_US = 150.0                    # inter-frame space the radio stays powered for
WAKE_US = 80.0                    # ramp-up / settling per connection event

#: Energy budget allocated to the *communication subsystem* per charge
#: cycle: 10 mAh at 3.0 V. This model accounts for radio and crypto only --
#: it does not include the 1024-channel analog front end or spike
#: processing, which dominate a real implant's power. "Battery hours"
#: derived from it therefore means "hours until the comms budget is gone",
#: not implant lifetime, and is only meaningful as a ratio between
#: conditions.
BATTERY_MJ = 108_000.0


def _frame_air_us(nbytes):
    return (nbytes + PHY_OVERHEAD_BYTES) * US_PER_BYTE + IFS_US


def tx_energy_uj(nbytes):
    """Energy to transmit one frame of `nbytes` application-visible bytes."""
    seconds = (_frame_air_us(nbytes) + WAKE_US) * 1e-6
    return seconds * I_TX_A * SUPPLY_V * 1e6


def rx_energy_uj(nbytes):
    """Energy to receive one frame.

    Charged even for frames that later fail authentication: the radio has
    already paid for the air time by the time the tag is checked. This is
    exactly why a flood of forged frames drains an implant whose crypto is
    otherwise perfect.
    """
    seconds = (_frame_air_us(nbytes) + WAKE_US) * 1e-6
    return seconds * I_RX_A * SUPPLY_V * 1e6


def cpu_energy_uj(micros):
    return micros * 1e-6 * I_CPU_A * SUPPLY_V * 1e6


def sleep_energy_uj(millis):
    return millis * 1e-3 * I_SLEEP_A * SUPPLY_V * 1e6


def battery_hours(mj_per_min):
    if mj_per_min <= 0:
        return float("inf")
    return BATTERY_MJ / mj_per_min / 60.0


class EnergyMeter:
    """Running total, split by cause so the DoS charts can attribute drain."""

    def __init__(self):
        self.tx_uj = 0.0
        self.rx_uj = 0.0
        self.cpu_uj = 0.0
        self.sleep_uj = 0.0
        self.rx_frames_rejected = 0

    def tx(self, nbytes):
        self.tx_uj += tx_energy_uj(nbytes)

    def rx(self, nbytes, accepted=True):
        self.rx_uj += rx_energy_uj(nbytes)
        if not accepted:
            self.rx_frames_rejected += 1

    def cpu(self, micros):
        self.cpu_uj += cpu_energy_uj(micros)

    def sleep(self, millis):
        self.sleep_uj += sleep_energy_uj(millis)

    @property
    def total_uj(self):
        return self.tx_uj + self.rx_uj + self.cpu_uj + self.sleep_uj

    def mj_per_min(self, elapsed_ms):
        if elapsed_ms <= 0:
            return 0.0
        return (self.total_uj / 1000.0) / (elapsed_ms / 60_000.0)
