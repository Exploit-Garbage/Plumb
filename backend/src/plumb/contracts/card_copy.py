"""Single-source bilingual copy & localization for interactive cards and system templates.

Zero reverse imports and zero ``sqlite3`` dependency: depends strictly on Python stdlib,
``plumb.contracts.i18n``, and ``plumb.contracts.ui_stream``. Never uses ASCII or CJK character
heuristics that could erase dynamic HTTP status codes, retry timers, or non-ASCII punctuation.
"""

from __future__ import annotations

from dataclasses import replace
import re

from plumb.contracts.i18n import is_en, tr
from plumb.contracts.ui_stream import CardAction, PendingInteractionCard

_DIALOGUE_ERR_ZH = '本次回答未完成：'
_DIALOGUE_ERR_EN = 'Reply interrupted before completion: '

_SYSTEM_COPY_PAIRS: tuple[tuple[str, str], ...] = (
    ('本次回复未能完成', 'Reply interrupted before completion'),
    ('需要补充更明确的意图', 'Please clarify your intent'),
    ('开始新的安全研究', 'Start new security research'),
    ('确认后才会执行该操作；下方仍可继续聊天。', 'Action runs only after your confirmation; chat stays open below.'),
    ('需要你补充外部环境或凭据信息', 'External environment or credential info needed'),
    ('当前检查缺少必要外部条件，已暂停重试等待补充。', 'Check paused awaiting required external prerequisite.'),
    ('回答已取消；原消息仍可重试或忽略。', 'Reply cancelled; the original message can still be retried or skipped.'),
    ('回答已输出，但尚未记录完整输入评估；可重试或忽略原消息。', 'Reply emitted without complete input assessment; retry or skip the message.'),
    ('回答执行清理尚未确认。', 'Reply execution cleanup is not yet confirmed.'),
    ('回答等待已取消。', 'Pending reply wait was cancelled.'),
    ('本会话的回复协调器仍在处理输入。', 'The dialogue coordinator for this conversation is still processing input.'),
    ('正在处理本会话明确请求的研究动作。', 'Applying the explicitly requested research action for this conversation.'),
    ('对话协调器在执行启动前中断，本轮未启动；可明确重试原消息。', 'Dialogue coordinator interrupted before launch; retry the original message.'),
    ('对话协调器在执行中断后已确认子进程退出；可明确重试原消息。', 'Dialogue coordinator confirmed subprocess exit after interruption; retry the original message.'),
    ('对话协调器在执行注册前中断，本轮未启动；可明确重试原消息。', 'Dialogue coordinator interrupted before registration; retry the original message.'),
    ('收到较新的输入，旧动作未执行；Lead 将结合最新消息重新判断原请求。', 'Newer input arrived before this action ran; Lead will re-evaluate with your latest message.'),
    ('本轮包含多个研究动作，尚未执行；请明确要先执行哪一项，其余请求仍保留。', 'Multiple research actions were proposed; specify which one to execute first.'),
    ('动作处理进程已退出，执行结果尚未确认；请先查看任务现状，再明确下一步。', 'Action worker exited with unconfirmed outcome; inspect task status before deciding next step.'),
    ('开始研究需要明确的范围和读取授权。', 'Starting research requires an explicit target scope and read authorization.'),
    ('解析后的远程目标与原始输入不一致；请明确研究目录。', 'Resolved remote target differed from input; clarify the target directory.'),
    ('已编辑或撤回的原消息仅保留为历史；请重试当前消息或发送新输入。', 'Edited or withdrawn message is kept as history; retry the current message or send new input.'),
    ('用户明确忽略本条未处理输入。', 'Operator explicitly skipped this unhandled input.'),
    ('研究已结束；补充保留为对话上下文，不会自动进入后续任务。', 'Research has ended; follow-up is retained as conversation context without auto-entering future tasks.'),
    ('当前任务为单专家调试运行，没有自动 Leader 评估；内容仅保存为备注。', 'Single-specialist debug run has no automatic Lead assessment; input saved as note only.'),
    ('会话尚未关联研究任务；输入由对话处理。', 'Conversation has no linked research task yet; handled in dialogue.'),
    ('尚未关联研究任务；补充保留在本会话中。', 'No research task linked yet; follow-up is retained in this conversation.'),
    ('研究已结束或授权已停止；补充仅保留为原任务的对话上下文。', 'Research has ended or authorization stopped; follow-up is retained as conversation context only.'),
    ('历史记录未保存暂停触发来源，无法判断具体入口。', 'Pause trigger source was not recorded in historical ledger.'),
    ('收到对话中的明确暂停请求。', 'Explicit pause requested in conversation.'),
    ('收到 /pause 命令。', 'Received /pause command.'),
    ('收到退出命令；退出前暂停并清理研究。', 'Exit requested; pausing and cleaning up research before exit.'),
    ('主界面收到 Esc 暂停输入。', 'Received Esc pause input.'),
    ('快捷控制栏收到暂停请求。', 'Pause requested from interrupt control bar.'),
    ('收到中断输入（Ctrl-C 或 SIGINT）。', 'Interrupt received (Ctrl-C or SIGINT).'),
    ('收到 Ctrl-D 退出输入；退出前暂停并清理研究。', 'Received Ctrl-D EOF; pausing and cleaning up research before exit.'),
    ('终端输入已关闭；暂停并清理研究。', 'Terminal input closed; pausing and cleaning up research.'),
    ('终端异常退出；暂停并清理研究。', 'Terminal exited unexpectedly; pausing and cleaning up research.'),
    ('终端界面已结束；暂停并清理研究。', 'Terminal session ended; pausing and cleaning up research.'),
    ('终端状态读取异常；暂停并清理研究。', 'Terminal observer error; pausing and cleaning up research.'),
    ('当前宿主正在关闭；暂停其负责的研究。', 'Host shutting down; pausing owned research.'),
    ('协调器中断并暂停在途研究以执行安全清理。', 'Coordinator interrupted; pausing active research for safe cleanup.'),
    ('协调器捕获不可局部隔离的内部异常，触发安全暂停以保护共享状态。', 'Coordinator caught an unisolated internal error; pausing safely.'),
    ('会话执行发生不可局部隔离异常，触发任务暂停并清理在途会话。', 'Unisolated session execution error; pausing task and cleaning up active sessions.'),
    ('Lead 编排发生异常，触发任务暂停并清理在途会话。', 'Lead orchestration error; pausing task and cleaning up active sessions.'),
    ('模型服务商配额已耗尽，自动暂停研究等待配额重置或切换服务商。', 'Model provider quota exhausted; research auto-paused awaiting reset or provider switch.'),
    ('实验节点命令清理回执未确认，内核自动挂起任务并保留执行归属等待清理核对。', 'Lab cleanup receipt unconfirmed; task suspended awaiting cleanup verification.'),
    ('调用方未提供暂停触发来源。', 'Pause requested without explicit caller source.'),
    ('模型服务商限流恢复中，等待错峰启动。', 'Model provider rate limit recovering; pacing next launch.'),
)
_EXACT_TO_EN = {zh: en for zh, en in _SYSTEM_COPY_PAIRS} | {en: en for _zh, en in _SYSTEM_COPY_PAIRS}
_EXACT_TO_ZH = {en: zh for zh, en in _SYSTEM_COPY_PAIRS} | {zh: zh for zh, _en in _SYSTEM_COPY_PAIRS}

_SAVE_FAILURES = (
    ('对话归档保存失败：', 'Failed to save dialogue archive: '),
    ('对话服务商失败回执保存失败：', 'Failed to save dialogue provider failure receipt: '),
    ('对话结果回执保存失败：', 'Failed to save dialogue turn receipt: '),
)
# Only split at a known system suffix. Provider errors can contain their own punctuation.
_SAVE_BOUNDARY = re.compile(r'(?:；|; )(?=' + '|'.join(p for pair in _SAVE_FAILURES for p in pair) + ')')
_QUOTA_ZH_RE = re.compile(r'^模型服务商 (\S+) 配额已耗尽，熔断至 ([0-9: -]+) 后继续(?:（(.*)）)?。$', re.DOTALL)
_QUOTA_EN_RE = re.compile(r'^Model provider (\S+) quota exhausted; circuit open until ([0-9: -]+)(?: \((.*)\))?\.$', re.DOTALL)
_COOL_ZH_RE = re.compile(r'^模型服务商 (\S+) 限流，冷却至 ([0-9: -]+) 后继续。$')
_COOL_EN_RE = re.compile(r'^Model provider (\S+) rate limited; cooling down until ([0-9: -]+)\.$')
_PACE_ZH_RE = re.compile(r'^模型服务商 (\S+) 限流恢复中，等待错峰启动。$')
_PACE_EN_RE = re.compile(r'^Model provider (\S+) rate limit recovering; pacing next launch\.$')


def _translate_template_text(text: str, *, want_en: bool) -> str | None:
    for pfx in (_DIALOGUE_ERR_ZH, _DIALOGUE_ERR_EN):
        if text.startswith(pfx):
            tail = translate_system_text(text[len(pfx):], lang='en' if want_en else 'zh')
            return (_DIALOGUE_ERR_EN if want_en else _DIALOGUE_ERR_ZH) + tail
    for zh, en in _SAVE_FAILURES:
        source, target = (zh, en) if want_en else (en, zh)
        if text.startswith(source):
            return target + text[len(source):]
    if want_en:
        if m := _QUOTA_ZH_RE.match(text):
            det = f' ({m.group(3)})' if m.group(3) else ''
            return f'Model provider {m.group(1)} quota exhausted; circuit open until {m.group(2)}{det}.'
        if m := _COOL_ZH_RE.match(text):
            return f'Model provider {m.group(1)} rate limited; cooling down until {m.group(2)}.'
        if m := _PACE_ZH_RE.match(text):
            return f'Model provider {m.group(1)} rate limit recovering; pacing next launch.'
        return None
    if m := _QUOTA_EN_RE.match(text):
        det = f'（{m.group(3)}）' if m.group(3) else ''
        return f'模型服务商 {m.group(1)} 配额已耗尽，熔断至 {m.group(2)} 后继续{det}。'
    if m := _COOL_EN_RE.match(text):
        return f'模型服务商 {m.group(1)} 限流，冷却至 {m.group(2)} 后继续。'
    if m := _PACE_EN_RE.match(text):
        return f'模型服务商 {m.group(1)} 限流恢复中，等待错峰启动。'
    return None


def translate_system_text(raw: str | None, *, lang: str | None = None) -> str:
    """Translate known Plumb fixed copy while preserving 100% of external errors & punctuation."""
    text = '' if raw is None else str(raw)
    if not text:
        return ''
    want_en = is_en(lang=lang)
    table = _EXACT_TO_EN if want_en else _EXACT_TO_ZH
    separator = '; ' if want_en else '；'
    return separator.join(
        table.get(part) or _translate_template_text(part, want_en=want_en) or part
        for part in _SAVE_BOUNDARY.split(text)
    )


def localize_dialogue_error_text(
    text: str,
    *,
    partial_reply_text: str | None = None,
    error_reason: str | None = None,
    lang: str | None = None,
) -> str:
    """Project a ``dialogue_error`` body in current language while keeping streamed partial prefix intact."""
    prefix = tr(_DIALOGUE_ERR_ZH, _DIALOGUE_ERR_EN, lang=lang)
    if error_reason is not None:
        partial = partial_reply_text or ''
        return (partial + '\n\n' if partial else '') + prefix + translate_system_text(error_reason, lang=lang)
    raw = text or ''
    for pfx in (_DIALOGUE_ERR_ZH, _DIALOGUE_ERR_EN):
        if raw.startswith(pfx):
            return prefix + translate_system_text(raw[len(pfx):], lang=lang)
    head, sep, tail = raw.rpartition('\n\n')
    if sep:
        for pfx in (_DIALOGUE_ERR_ZH, _DIALOGUE_ERR_EN):
            if tail.startswith(pfx):
                return head + '\n\n' + prefix + translate_system_text(tail[len(pfx):], lang=lang)
    for pfx in (_DIALOGUE_ERR_ZH, _DIALOGUE_ERR_EN):
        marker = '\n\n' + pfx
        idx = raw.rfind(marker)
        if idx >= 0:
            return raw[:idx] + '\n\n' + prefix + translate_system_text(raw[idx + len(marker):], lang=lang)
    return raw


def _action_name_label(action_name: str) -> str:
    return {
        'start': tr('启动研究', 'Start Research'),
        'continue': tr('继续研究', 'Continue Research'),
        'pause': tr('暂停研究', 'Pause Research'),
        'stop': tr('停止任务', 'Stop Task'),
    }.get(action_name, action_name)


def _localize_action(action: CardAction, *, action_label: str = '') -> CardAction:
    aid = action.action_id
    if aid == 'authorize_confirm':
        lbl = tr('同意并开始研究', 'Authorize & Start')
    elif aid == 'authorize_edit':
        lbl = tr('修改授权目录', 'Edit Read Roots')
    elif aid in ('authorize_cancel', 'dismiss_message'):
        is_skip = action.key == 'd' and not action_label and aid == 'dismiss_message' and action.label in ('跳过这条', 'Skip', '跳过此条')
        lbl = tr('跳过这条', 'Skip') if is_skip else tr('暂不执行', 'Not Now')
    elif aid == 'proposal_apply':
        lbl = tr(f'确认{action_label}', f'Confirm {action_label}')
    elif aid == 'external_input_fill':
        lbl = tr('填写补充信息', 'Supply Input')
    elif aid == 'retry_message':
        lbl = tr('重试回复', 'Retry Reply')
    elif aid == 'resume_pending_reply':
        lbl = tr('继续生成回复', 'Resume Reply')
    else:
        lbl = action.label
    return replace(action, label=lbl)


def build_authorization_card(
    *,
    card_id: str,
    goal_text: str,
    metadata: dict,
    cancel_action_id: str = 'dismiss_message',
    priority: int = 10,
) -> PendingInteractionCard:
    clean_goal = translate_system_text(goal_text or '') or tr('开始新的安全研究', 'Start new security research')
    return PendingInteractionCard(
        card_id=card_id,
        kind='authorization',
        title=tr('需要你授权读取目录', 'Authorize Local Read Scope'),
        summary=tr(f'Plumb 请求开始研究：{clean_goal}', f'Plumb requests permission to start: {clean_goal}'),
        detail_lines=(
            tr(
                '在你同意前不会读取本地代码，也不会启动测试环境；下方仍可先聊天问清楚。',
                'No local files are read and no lab runs until you approve; you can keep chatting below.',
            ),
        ),
        actions=(
            CardAction('enter', tr('同意并开始研究', 'Authorize & Start'), 'authorize_confirm', primary=True),
            CardAction('e', tr('修改授权目录', 'Edit Read Roots'), 'authorize_edit'),
            CardAction('d', tr('暂不执行', 'Not Now'), cancel_action_id, destructive=True),
        ),
        metadata=metadata,
        priority=priority,
    )


def external_input_form_copy(
    meta: dict,
    *,
    fallback_title: str = '',
    fallback_prompt: str = '',
) -> tuple[str, str]:
    raw_eid = str(meta.get('expert_id') or '').strip()
    expert_id = tr('专家', 'specialist') if raw_eid in ('', '专家', 'specialist') else raw_eid
    title = tr(f'专家需要你补充信息（{expert_id}）', f'Specialist Needs External Input ({expert_id})')
    req_texts = meta.get('req_texts')
    sep = tr('；', '; ')
    if isinstance(req_texts, (list, tuple)):
        items = [translate_system_text(str(x)) for x in req_texts if x]
        prompt = (
            sep.join(items)
            if items
            else tr('需要你补充外部环境或凭据信息', 'External environment or credential info needed')
        )
    else:
        raw_req = str(meta.get('required_input') or fallback_prompt or '')
        prompt = translate_system_text(raw_req) or tr(
            '需要你补充外部环境或凭据信息',
            'External environment or credential info needed',
        )
    return (title or fallback_title), prompt


def build_external_input_card(
    *,
    card_id: str,
    expert_id: str,
    req_texts: tuple[str, ...],
    reason_texts: tuple[str, ...],
    metadata: dict,
    priority: int = 20,
) -> PendingInteractionCard:
    meta = {**metadata, 'expert_id': expert_id, 'req_texts': req_texts, 'reason_texts': reason_texts}
    title, summary = external_input_form_copy(meta)
    sep = tr('；', '; ')
    reasons = [translate_system_text(str(x)) for x in reason_texts if x]
    rsn = (
        sep.join(reasons)
        if reasons
        else tr('当前检查缺少必要外部条件，已暂停重试等待补充。', 'Check paused awaiting required external prerequisite.')
    )
    meta.setdefault('required_input', summary)
    meta.setdefault('reason', rsn)
    return PendingInteractionCard(
        card_id=card_id,
        kind='external_input',
        title=title,
        summary=summary,
        detail_lines=(
            tr(f'原因：{rsn}', f'Reason: {rsn}'),
            tr('填写后将提交给 Plumb 统一评估并安排复查。', 'Submitted input goes to Plumb for assessment & scheduling.'),
        ),
        actions=(CardAction('enter', tr('填写补充信息', 'Supply Input'), 'external_input_fill', primary=True),),
        metadata=meta,
        priority=priority,
    )


def build_proposal_card(
    *,
    card_id: str,
    action_name: str,
    summary_text: str,
    proposal_reason: str,
    metadata: dict,
    priority: int = 30,
) -> PendingInteractionCard:
    action_label = _action_name_label(action_name or 'start')
    detail_text = translate_system_text(proposal_reason) if proposal_reason else tr(
        '确认后才会执行该操作；下方仍可继续聊天。',
        'Action runs only after your confirmation; chat stays open below.',
    )
    return PendingInteractionCard(
        card_id=card_id,
        kind='proposal',
        title=tr(f'等待你确认：{action_label}', f'Approval Needed: {action_label}'),
        summary=summary_text or action_label,
        detail_lines=(detail_text,),
        actions=(
            CardAction('enter', tr(f'确认{action_label}', f'Confirm {action_label}'), 'proposal_apply', primary=True),
            CardAction('d', tr('暂不执行', 'Not Now'), 'dismiss_message', destructive=True),
        ),
        metadata=metadata,
        priority=priority,
    )


def build_reply_issue_card(
    *,
    card_id: str,
    is_failed: bool,
    summary: str,
    reason: str | None,
    metadata: dict,
    priority: int | None = None,
) -> PendingInteractionCard:
    default_reason = (
        tr('本次回复未能完成', 'Reply interrupted before completion')
        if is_failed
        else tr('需要补充更明确的意图', 'Please clarify your intent')
    )
    clean_reason = translate_system_text(reason) if (reason and str(reason).strip()) else default_reason
    return PendingInteractionCard(
        card_id=card_id,
        kind='reply_failure' if is_failed else 'clarification',
        title=tr('上一条消息回复中断', 'Previous Reply Interrupted') if is_failed else tr('这条请求需要再明确一下', 'Clarification Needed'),
        summary=summary,
        detail_lines=(clean_reason,),
        actions=(
            CardAction('enter', tr('重试回复', 'Retry Reply'), 'retry_message', primary=True),
            CardAction('d', tr('跳过这条', 'Skip'), 'dismiss_message', destructive=True),
        ),
        metadata=metadata,
        priority=(40 if is_failed else 45) if priority is None else priority,
    )


def build_reply_resume_card(
    *,
    card_id: str,
    summary: str,
    is_waiting: bool,
    wait_reason: str,
    metadata: dict,
    priority: int = 38,
) -> PendingInteractionCard:
    if is_waiting:
        title = tr('待回复消息已暂停等待', 'Pending Reply Paused (Quota / Capacity Wait)')
        clean_wait = translate_system_text(wait_reason.strip()) if wait_reason and wait_reason.strip() else ''
        detail_lines = (
            *((clean_wait,) if clean_wait else ()),
            tr('配额恢复、扩容或条件就绪后，按回车继续生成回复。', 'Once quota or capacity recovers, press Enter to resume reply.'),
        )
    else:
        title = tr('检测到历史会话未完成的待回复消息', 'Unfinished Reply from Resumed Conversation')
        detail_lines = (
            tr(
                '恢复历史会话时默认只读打开，不会自动触发模型回复；确认后继续回答。',
                'Resumed sessions open read-only without auto-calling the model; confirm to generate reply.',
            ),
        )
    return PendingInteractionCard(
        card_id=card_id,
        kind='reply_resume',
        title=title,
        summary=summary,
        detail_lines=detail_lines,
        actions=(
            CardAction('enter', tr('继续生成回复', 'Resume Reply'), 'resume_pending_reply', primary=True),
            CardAction('d', tr('跳过这条', 'Skip'), 'dismiss_message', destructive=True),
        ),
        metadata=metadata,
        priority=priority,
    )


def _relocalize_reply_or_clarification(card: PendingInteractionCard, meta: dict) -> PendingInteractionCard:
    is_failed = card.kind == 'reply_failure'
    raw_reason = str(meta.get('reason') or (card.detail_lines[0] if card.detail_lines else '') or '')
    rebuilt = build_reply_issue_card(
        card_id=card.card_id,
        is_failed=is_failed,
        summary=card.summary,
        reason=raw_reason,
        metadata=meta,
        priority=card.priority,
    )
    actions = tuple(
        replace(
            a,
            label=(
                tr('重试回复', 'Retry Reply') if a.action_id == 'retry_message'
                else tr('跳过这条', 'Skip') if a.action_id == 'dismiss_message'
                else _localize_action(a).label
            ),
        )
        for a in card.actions
    )
    return replace(card, title=rebuilt.title, detail_lines=rebuilt.detail_lines, actions=actions)


def _relocalize_external_input(card: PendingInteractionCard, meta: dict) -> PendingInteractionCard:
    title, summary = external_input_form_copy(meta, fallback_title=card.title, fallback_prompt=card.summary)
    reason_texts = meta.get('reason_texts')
    sep = tr('；', '; ')
    if isinstance(reason_texts, (list, tuple)):
        items = [translate_system_text(str(x)) for x in reason_texts if x]
        rsn = (
            sep.join(items)
            if items
            else tr('当前检查缺少必要外部条件，已暂停重试等待补充。', 'Check paused awaiting required external prerequisite.')
        )
    else:
        rsn = translate_system_text(str(meta.get('reason') or ''))
    actions = tuple(_localize_action(a) for a in card.actions)
    return replace(
        card,
        title=title,
        summary=summary,
        detail_lines=(
            tr(f'原因：{rsn}', f'Reason: {rsn}'),
            tr('填写后将提交给 Plumb 统一评估并安排复查。', 'Submitted input goes to Plumb for assessment & scheduling.'),
        ),
        actions=actions,
    )


def localize_pending_card(card: PendingInteractionCard) -> PendingInteractionCard:
    """O(1) pure-memory re-localization of built-in system cards on ``/lang`` hot switch."""
    kind = getattr(card, 'kind', '')
    meta = card.metadata if isinstance(getattr(card, 'metadata', None), dict) else {}
    if kind in ('reply_failure', 'clarification'):
        return _relocalize_reply_or_clarification(card, meta)
    if kind == 'authorization':
        rebuilt = build_authorization_card(
            card_id=card.card_id,
            goal_text=str(meta.get('text') or ''),
            metadata=meta,
            priority=card.priority,
        )
        actions = tuple(_localize_action(a, action_label='auth') for a in card.actions)
        return replace(card, title=rebuilt.title, summary=rebuilt.summary, detail_lines=rebuilt.detail_lines, actions=actions)
    if kind == 'proposal':
        action_name = str(meta.get('action') or 'start')
        action_label = _action_name_label(action_name)
        raw_prop_reason = str(meta.get('proposal_reason') or (card.detail_lines[0] if card.detail_lines else '') or '')
        rebuilt = build_proposal_card(
            card_id=card.card_id,
            action_name=action_name,
            summary_text=str(meta.get('text') or card.summary or action_label),
            proposal_reason=raw_prop_reason,
            metadata=meta,
            priority=card.priority,
        )
        actions = tuple(_localize_action(a, action_label=action_label) for a in card.actions)
        return replace(card, title=rebuilt.title, summary=rebuilt.summary, detail_lines=rebuilt.detail_lines, actions=actions)
    if kind == 'external_input':
        return _relocalize_external_input(card, meta)
    if kind == 'reply_resume':
        is_waiting = meta.get('reply_status') == 'waiting' or '等待' in card.title or 'Quota' in card.title
        rebuilt = build_reply_resume_card(
            card_id=card.card_id,
            summary=card.summary,
            is_waiting=is_waiting,
            wait_reason=str(meta.get('wait_reason') or ''),
            metadata=meta,
            priority=card.priority,
        )
        actions = tuple(
            replace(a, label=tr('跳过这条', 'Skip') if a.action_id == 'dismiss_message' else _localize_action(a).label)
            for a in card.actions
        )
        return replace(card, title=rebuilt.title, detail_lines=rebuilt.detail_lines, actions=actions)
    return card
