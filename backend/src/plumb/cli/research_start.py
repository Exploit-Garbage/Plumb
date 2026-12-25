"""Research experience timings retain uncertain bounds instead of implying success."""


from plumb.cli.i18n import tr


def timing_text(timing):
    if not timing:
        return ''
    delay = timing['research_delay_s']
    return (
        tr('目标材料准备耗时：', 'Material readiness wait: ') + _interval(timing['material_wait_s'])
        + tr(' · 启动研究耗时：', ' · Research launch latency: ') + _interval(delay)
        + tr(' · 首份可复核产物耗时：', ' · First reviewable artifact: ') + _interval(timing['result_delay_s'])
    )


def _interval(interval):
    lower, upper = interval['lower'], interval['upper']
    if lower is None or upper is None:
        return tr('时间未知', 'unknown')
    unit = tr('分钟', 'min')
    if lower == upper:
        return f'{lower / 60:.1f} {unit}'
    return f'{lower / 60:.1f}–{upper / 60:.1f} {unit}'
