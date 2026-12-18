from rich import box
from rich.table import Table
from rich.text import Text

from warden.core.plugins.base import Plugin


def key_value_table(rows: list[tuple[str, object]]) -> Table:
    table = Table.grid(padding=(0, 2))
    table.add_column(no_wrap=True)
    table.add_column()
    for key, value in rows:
        cell = value if isinstance(value, Text) else Text(str(value))
        table.add_row(Text(key, style="muted"), cell)
    return table


def plugins_table(plugin_classes: list[type[Plugin]]) -> Table:
    table = Table(box=box.SIMPLE_HEAD, header_style="accent", pad_edge=False)
    table.add_column("Plugin", no_wrap=True)
    table.add_column("Phase", no_wrap=True)
    table.add_column("Intrusif", no_wrap=True)
    table.add_column("Description")
    for plugin_cls in plugin_classes:
        intrusive = Text("oui", style="warning") if plugin_cls.intrusive else Text("-", style="muted")
        table.add_row(plugin_cls.name, plugin_cls.phase, intrusive, plugin_cls.description)
    return table
