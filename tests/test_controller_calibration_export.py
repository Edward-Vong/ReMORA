import importlib
import sys
import types
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


class FakeLogger:
    def __init__(self):
        self.infos = []
        self.warnings = []
        self.exceptions = []

    def info(self, message, *args):
        self.infos.append((message, args))

    def warning(self, message, *args):
        self.warnings.append((message, args))

    def exception(self, message, *args):
        self.exceptions.append((message, args))


def _install_ryu_stubs():
    if "ryu" in sys.modules:
        return

    ryu = types.ModuleType("ryu")
    base = types.ModuleType("ryu.base")
    app_manager = types.ModuleType("ryu.base.app_manager")

    class RyuApp:
        def __init__(self, *args, **kwargs):
            self.logger = FakeLogger()

    app_manager.RyuApp = RyuApp
    base.app_manager = app_manager

    controller_pkg = types.ModuleType("ryu.controller")
    ofp_event = types.ModuleType("ryu.controller.ofp_event")
    ofp_event.EventOFPSwitchFeatures = type("EventOFPSwitchFeatures", (), {})
    ofp_event.EventOFPPacketIn = type("EventOFPPacketIn", (), {})

    handler = types.ModuleType("ryu.controller.handler")
    handler.CONFIG_DISPATCHER = object()
    handler.MAIN_DISPATCHER = object()

    def set_ev_cls(*args, **kwargs):
        def decorator(func):
            return func

        return decorator

    handler.set_ev_cls = set_ev_cls

    ofproto_pkg = types.ModuleType("ryu.ofproto")
    ofproto_v1_3 = types.ModuleType("ryu.ofproto.ofproto_v1_3")
    ofproto_v1_3.OFP_VERSION = 4
    ofproto_pkg.ofproto_v1_3 = ofproto_v1_3

    lib_pkg = types.ModuleType("ryu.lib")
    packet_pkg = types.ModuleType("ryu.lib.packet")
    arp_mod = types.ModuleType("ryu.lib.packet.arp")
    ethernet_mod = types.ModuleType("ryu.lib.packet.ethernet")
    ether_types_mod = types.ModuleType("ryu.lib.packet.ether_types")
    ipv4_mod = types.ModuleType("ryu.lib.packet.ipv4")
    packet_mod = types.ModuleType("ryu.lib.packet.packet")

    class ArpPacket:
        pass

    class EthernetPacket:
        pass

    class IPv4Packet:
        pass

    class Packet:
        pass

    arp_mod.arp = ArpPacket
    arp_mod.ARP_REQUEST = 1
    arp_mod.ARP_REPLY = 2
    ethernet_mod.ethernet = EthernetPacket
    ether_types_mod.ETH_TYPE_LLDP = 0x88CC
    ether_types_mod.ETH_TYPE_ARP = 0x0806
    ether_types_mod.ETH_TYPE_IP = 0x0800
    ipv4_mod.ipv4 = IPv4Packet
    packet_mod.Packet = Packet

    packet_pkg.arp = arp_mod
    packet_pkg.ethernet = ethernet_mod
    packet_pkg.ether_types = ether_types_mod
    packet_pkg.ipv4 = ipv4_mod
    packet_pkg.packet = packet_mod
    lib_pkg.packet = packet_pkg

    sys.modules.update(
        {
            "ryu": ryu,
            "ryu.base": base,
            "ryu.base.app_manager": app_manager,
            "ryu.controller": controller_pkg,
            "ryu.controller.ofp_event": ofp_event,
            "ryu.controller.handler": handler,
            "ryu.ofproto": ofproto_pkg,
            "ryu.ofproto.ofproto_v1_3": ofproto_v1_3,
            "ryu.lib": lib_pkg,
            "ryu.lib.packet": packet_pkg,
            "ryu.lib.packet.arp": arp_mod,
            "ryu.lib.packet.ethernet": ethernet_mod,
            "ryu.lib.packet.ether_types": ether_types_mod,
            "ryu.lib.packet.ipv4": ipv4_mod,
            "ryu.lib.packet.packet": packet_mod,
        }
    )
    ryu.base = base
    ryu.controller = controller_pkg
    ryu.ofproto = ofproto_pkg
    ryu.lib = lib_pkg


_install_ryu_stubs()
controller = importlib.import_module("controller")


class FakeFlowManager:
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def _call(*args, **kwargs):
            self.calls.append((name, args, kwargs))

        return _call


class FakeRuntimeContext:
    def __init__(self, *, should_fail=False):
        self.should_fail = should_fail
        self.calls = []

    def export_calibration(self, path):
        self.calls.append(path)
        if self.should_fail:
            raise RuntimeError("export failed")
        Path(path).write_text("{}", encoding="utf-8")


def _make_controller(*, runtime_context=None):
    instance = controller.RemoraController.__new__(controller.RemoraController)
    instance.logger = FakeLogger()
    instance.runtime_context = runtime_context if runtime_context is not None else FakeRuntimeContext()
    instance.flow_manager = FakeFlowManager()
    return instance


def test_export_calibration_results_uses_default_path_and_calls_runtime_context(tmp_path, monkeypatch):
    default_path = tmp_path / "data" / "calibration" / "passive_calibration.json"
    monkeypatch.setattr(controller, "DEFAULT_CALIBRATION_EXPORT_PATH", default_path)
    instance = _make_controller()

    result = instance.export_calibration_results()

    assert result == str(default_path)
    assert instance.runtime_context.calls == [str(default_path)]
    assert default_path.exists()
    assert default_path.parent.exists()
    assert instance.flow_manager.calls == []


def test_export_calibration_results_failure_is_warning_only(tmp_path, monkeypatch):
    default_path = tmp_path / "data" / "calibration" / "passive_calibration.json"
    monkeypatch.setattr(controller, "DEFAULT_CALIBRATION_EXPORT_PATH", default_path)
    instance = _make_controller(runtime_context=FakeRuntimeContext(should_fail=True))

    result = instance.export_calibration_results()

    assert result is None
    assert instance.runtime_context.calls == [str(default_path)]
    assert instance.logger.exceptions
    assert "failed to export passive calibration results" in instance.logger.exceptions[-1][0]
    assert instance.flow_manager.calls == []


def test_runtime_modules_resolve_to_repo_copy():
    import importlib

    controller_module = importlib.import_module("controller")
    runtime_context_module = importlib.import_module("runtime.context")
    runtime_calibration_module = importlib.import_module("runtime.calibration")
    runtime_debug_module = importlib.import_module("runtime.debug")

    assert Path(controller_module.__file__).resolve().samefile(REPO_ROOT / "src" / "controller.py")
    assert Path(runtime_context_module.__file__).resolve().samefile(REPO_ROOT / "src" / "runtime" / "context.py")
    assert Path(runtime_calibration_module.__file__).resolve().samefile(REPO_ROOT / "src" / "runtime" / "calibration.py")
    assert Path(runtime_debug_module.__file__).resolve().samefile(REPO_ROOT / "src" / "runtime" / "debug.py")
