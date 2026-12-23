"""Tests for Layer 4: adaptive high-contrast theme, AST markdown_ft, CJK width, Copy-Safe & DEC 2026."""

import unittest

from plumb.cli.markdown_ft import (
    cell_width,
    clip_cells,
    fragments_plain_text,
    render_markdown_lines,
    split_committed_blocks,
)
from plumb.cli.sync_renderer import (
    BEGIN_SYNC,
    END_SYNC,
    ProgressiveScrollbackCommitter,
    format_role_header,
    format_startup_banner,
    format_zero_day_card,
    wrap_sync_frame,
)
from plumb.cli.terminal_render import ChatEntry
from plumb.cli.theme import DEPTH_16, DEPTH_256, DEPTH_NONE, DEPTH_TRUECOLOR, POLARITY_DARK, POLARITY_LIGHT, build_theme
from plumb.contracts.ui_stream import RESPONSE_FORMAT_NATIVE_V3, STREAM_CHANNEL_FINAL, STREAM_CHANNEL_THINKING


class ThemeAndOrthogonalityTest(unittest.TestCase):
    def test_three_tier_color_and_no_color_adaptation(self):
        tc_dark = build_theme(env={'COLORTERM': 'truecolor'})
        self.assertEqual(tc_dark.depth, DEPTH_TRUECOLOR)
        self.assertEqual(tc_dark.polarity, POLARITY_DARK)
        # Strict color orthogonality: work.done (cyan) != verdict.ok (emerald green)
        self.assertNotEqual(tc_dark.token('work.done'), tc_dark.token('verdict.ok'))
        self.assertIn('#00e5ff', tc_dark.token('work.done'))
        self.assertIn('#00e676', tc_dark.token('verdict.ok'))

        tc_light = build_theme(env={'COLORTERM': 'truecolor', 'COLORFGBG': '0;15'})
        self.assertEqual(tc_light.polarity, POLARITY_LIGHT)

        c256 = build_theme(env={'TERM': 'xterm-256color'})
        self.assertEqual(c256.depth, DEPTH_256)

        c16 = build_theme(env={'TERM': 'xterm'})
        self.assertEqual(c16.depth, DEPTH_16)
        self.assertIn('ansicyan', c16.token('work.done'))
        self.assertIn('ansigreen', c16.token('verdict.ok'))

        none_theme = build_theme(env={'COLORTERM': 'truecolor', 'NO_COLOR': '1'})
        self.assertEqual(none_theme.depth, DEPTH_NONE)
        self.assertNotIn('#', none_theme.token('verdict.ok'))

    def test_all_theme_palettes_strictly_conform_to_prompt_toolkit_style_grammar(self):
        import re

        valid_attrs = {
            'bold', 'nobold', 'italic', 'noitalic', 'underline', 'nounderline',
            'strike', 'nostrike', 'blink', 'noblink', 'reverse', 'noreverse',
            'hidden', 'nohidden', 'dim', 'nodim',
        }
        valid_ansi = {
            'default', '',
            'ansidefault', 'ansiblack', 'ansired', 'ansigreen', 'ansiyellow',
            'ansiblue', 'ansimagenta', 'ansicyan', 'ansigray',
            'ansibrightblack', 'ansibrightred', 'ansibrightgreen', 'ansibrightyellow',
            'ansibrightblue', 'ansibrightmagenta', 'ansibrightcyan', 'ansiwhite',
        }
        hex_re = re.compile(r'^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$')

        for depth in (DEPTH_TRUECOLOR, DEPTH_256, DEPTH_16, DEPTH_NONE):
            for polarity in (POLARITY_DARK, POLARITY_LIGHT):
                palette = build_theme(depth=depth, polarity=polarity)
                for rule_name, style_str in palette.style_dict().items():
                    for part in style_str.split():
                        if part in valid_attrs:
                            continue
                        color = part[3:] if part.startswith(('fg:', 'bg:')) else part
                        is_valid = color in valid_ansi or bool(hex_re.fullmatch(color))
                        self.assertTrue(
                            is_valid,
                            f'Invalid prompt_toolkit color token {part!r} in ({depth}, {polarity}) rule {rule_name!r}',
                        )


class MarkdownAndCopySafetyTest(unittest.TestCase):
    def test_unified_cjk_and_combining_cell_width(self):
        self.assertEqual(cell_width('abc'), 3)
        self.assertEqual(cell_width('安全研究'), 8)
        # Zero-width combining acute accent must count as 0 columns
        self.assertEqual(cell_width('e\u0301'), 1)
        clipped = clip_cells('安全研究工作台测试文本', 10)
        self.assertLessEqual(cell_width(clipped), 10)
        self.assertTrue(clipped.endswith('…'))

    def test_scrollback_code_block_and_0day_card_are_copy_safe(self):
        md = (
            '复现命令如下：\n\n'
            '```bash\n'
            'curl -s http://127.0.0.1:8080/api/admin\n'
            'echo done\n'
            '```\n'
        )
        lines = render_markdown_lines(md, width=72)
        plain = fragments_plain_text(lines)
        # Strictly zero vertical border characters polluting multi-line selection
        for forbidden in ('│', '┃', '▎', '╭', '╮', '╰', '╯'):
            self.assertNotIn(forbidden, plain)
        self.assertIn('curl -s http://127.0.0.1:8080/api/admin', plain)

        card_lines = format_zero_day_card(
            [{'vul_name': 'demo_auth_bypass', 'directory_path': '/workspace/0day/demo_auth_bypass'}],
            width=72,
        )
        card_plain = fragments_plain_text(card_lines)
        for forbidden in ('│', '┃', '▎'):
            self.assertNotIn(forbidden, card_plain)
        self.assertIn('/workspace/0day/demo_auth_bypass/', card_plain)

    def test_markdown_it_ast_branch_preserves_html_block_images_inline_headings_and_list_paragraphs(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        import plumb.cli.markdown_ft as md_mod

        class _Tok:
            def __init__(self, ttype, content='', info='', children=None, attrs=None):
                self.type = ttype
                self.content = content
                self.info = info
                self.children = children
                self._attrs = attrs or {}

            def attrGet(self, name):
                return self._attrs.get(name)

        fake_tokens = [
            _Tok('heading_open'),
            _Tok('inline', children=[
                _Tok('text', content='发现 '),
                _Tok('strong_open'),
                _Tok('text', content='XSS'),
                _Tok('strong_close'),
                _Tok('text', content=' 与 '),
                _Tok('code_inline', content='eval()'),
            ]),
            _Tok('heading_close'),
            _Tok('html_block', content='<div><script>alert(1)</script></div>\n'),
            _Tok('ordered_list_open', attrs={'start': '1'}),
            _Tok('list_item_open'),
            _Tok('inline', children=[_Tok('text', content='第一段内容')]),
            _Tok('inline', children=[
                _Tok('text', content='同项第二段 '),
                _Tok('image', content='证据图', attrs={'src': 'evidence/poc.png'}),
            ]),
            _Tok('list_item_close'),
            _Tok('ordered_list_close'),
        ]

        class _FakeMd:
            def __init__(self, *_a, **_kw):
                pass

            def enable(self, *_a):
                return self

            def parse(self, _text):
                return fake_tokens

        with patch.object(md_mod, '_MarkdownIt', _FakeMd):
            rendered = render_markdown_lines('placeholder', width=72)
        plain = fragments_plain_text(rendered)
        self.assertIn('发现 XSS 与 eval()', plain)
        self.assertIn('<script>alert(1)</script>', plain)
        self.assertEqual(plain.count('1. '), 1)
        self.assertIn('[图片: 证据图] (evidence/poc.png)', plain)

    def test_split_committed_blocks_keeps_unclosed_fence_in_trailing(self):
        text = 'First paragraph.\n\n```python\nx = 1\n'
        committed, trailing = split_committed_blocks(text)
        self.assertEqual(committed, ['First paragraph.'])
        self.assertIn('```python', trailing)

        closed_text = text + '```\n\nTrailing line'
        committed2, trailing2 = split_committed_blocks(closed_text)
        self.assertEqual(len(committed2), 2)
        self.assertIn('x = 1', committed2[1])
        self.assertEqual(trailing2, 'Trailing line')


class SyncRendererAndProgressiveCommitTest(unittest.TestCase):
    def test_dec_mode_2026_wrap_and_startup_banner(self):
        wrapped = wrap_sync_frame('hello')
        self.assertTrue(wrapped.startswith(BEGIN_SYNC))
        self.assertTrue(wrapped.endswith(END_SYNC))

        # Full width (>=65 cols): renders both Plumb-Bob emblem ('▀▀█╬█▀▀') + 6-row 3D 'PLUMB' wordmark ('██████╗')
        banner_wide = format_startup_banner(workspace='/workspace/demo', product='default', width=96)
        plain_wide = fragments_plain_text(banner_wide)
        self.assertGreaterEqual(len(banner_wide), 12)
        self.assertIn('PLUMB', plain_wide)
        self.assertIn('██████╗', plain_wide)
        self.assertIn('▀▀█╬█▀▀', plain_wide)
        for line in banner_wide:
            self.assertLessEqual(cell_width(''.join(t for _s, t in line)), 96)

        # Medium width (52..64 cols): renders 3D 'PLUMB' wordmark without overflowing width
        banner_mid = format_startup_banner(workspace='/workspace/demo', product='default', width=56)
        plain_mid = fragments_plain_text(banner_mid)
        self.assertIn('██████╗', plain_mid)
        self.assertNotIn('▀▀█╬█▀▀', plain_mid)
        for line in banner_mid:
            self.assertLessEqual(cell_width(''.join(t for _s, t in line)), 56)

        # Narrow pane (<52 cols): degrades cleanly without broken ASCII wrapping
        banner_narrow = format_startup_banner(workspace='/workspace/demo', product='default', width=40)
        for line in banner_narrow:
            self.assertLessEqual(cell_width(''.join(t for _s, t in line)), 40)

        # Non-TUI TTY ANSI startup logo respects NO_COLOR & TrueColor
        from plumb.cli.sync_renderer import format_ansi_startup_logo

        plain_logo = format_ansi_startup_logo(width=88, env={'NO_COLOR': '1'})
        self.assertIn('██████╗', plain_logo)
        self.assertNotIn('\x1b[', plain_logo)
        color_logo = format_ansi_startup_logo(width=88, env={'COLORTERM': 'truecolor'})
        self.assertIn('\x1b[1;38;2;', color_logo)

    def test_progressive_committer_isolates_thinking_and_avoids_duplicate_headings(self):
        committer = ProgressiveScrollbackCommitter()
        think = ChatEntry(
            key='reply-1:native:think',
            role='assistant',
            text='Inspecting routes...',
            created_at=1000.0,
            label='Plumb',
            kind='message',
            streaming=True,
            message_phase='commentary',
            response_format=RESPONSE_FORMAT_NATIVE_V3,
            reply_id='reply-1',
            stream_channel=STREAM_CHANNEL_THINKING,
        )
        commits, live = committer.collect([think], width=72)
        self.assertEqual(commits, [])
        self.assertIn('正在思考', fragments_plain_text(live))

        # Stream first closed paragraph + active second paragraph on final channel
        stream_final = ChatEntry(
            key='reply-1:native:final',
            role='assistant',
            text='Paragraph one.\n\nParagraph two in progress',
            created_at=1001.0,
            label='Plumb',
            kind='message',
            streaming=True,
            message_phase='final_answer',
            response_format=RESPONSE_FORMAT_NATIVE_V3,
            reply_id='reply-1',
            stream_channel=STREAM_CHANNEL_FINAL,
        )
        commits1, live1 = committer.collect([think, stream_final], width=72)
        plain1 = fragments_plain_text(commits1)
        self.assertIn('Plumb', plain1)
        self.assertIn('Paragraph one.', plain1)
        self.assertNotIn('Paragraph two', plain1)
        self.assertIn('Paragraph two in progress', fragments_plain_text(live1))

        # Settled durable reply arrives with monotonic prefix -> seals seamlessly with ZERO '回复更新' or duplicate title
        settled = ChatEntry(
            key='reply-1',
            role='assistant',
            text='Paragraph one.\n\nParagraph two finished.',
            created_at=1002.0,
            label='Plumb',
            kind='dialogue_reply',
            streaming=False,
            content_format='plain_text',
            response_format=RESPONSE_FORMAT_NATIVE_V3,
        )
        commits2, live2 = committer.collect([settled], width=72)
        plain2 = fragments_plain_text(commits2)
        self.assertIn('Paragraph two finished.', plain2)
        self.assertNotIn('Paragraph one.', plain2)
        self.assertNotIn('回复更新', plain2)
        self.assertNotIn('● Plumb', plain2)
        self.assertEqual(live2, [])

    def test_role_header_has_no_left_gutter_on_body(self):
        hdr = format_role_header(role='user', actor='你', badge_text='✓ Plumb 已采纳')
        text = ''.join(part for _s, part in hdr)
        self.assertIn('❯ 你', text)
        self.assertIn('✓ Plumb 已采纳', text)

    def test_progressive_committer_handles_multi_blank_lines_legacy_json_and_completed_tail(self):
        committer = ProgressiveScrollbackCommitter()
        # 1. Multi-blank lines (\n\n\n) must NOT trigger false non-monotonic '补充更新'
        stream_multi = ChatEntry(
            key='reply-m:native:1',
            role='assistant',
            text='Alpha block.\n\n\nBeta tail',
            created_at=100.0,
            label='Plumb',
            kind='message',
            streaming=True,
            message_phase='final_answer',
            response_format=RESPONSE_FORMAT_NATIVE_V3,
            reply_id='reply-m',
            stream_channel=STREAM_CHANNEL_FINAL,
        )
        c1, l1 = committer.collect([stream_multi], width=72)
        self.assertIn('Alpha block.', fragments_plain_text(c1))
        self.assertIn('Beta tail', fragments_plain_text(l1))

        # Completed stream item before durable reply arrives must keep tail visible (no vanishing flash!)
        completed_item = ChatEntry(
            key='reply-m:native:1',
            role='assistant',
            text='Alpha block.\n\n\nBeta tail done.',
            created_at=101.0,
            label='Plumb',
            kind='message',
            streaming=False,
            message_phase='final_answer',
            response_format=RESPONSE_FORMAT_NATIVE_V3,
            reply_id='reply-m',
            stream_channel=STREAM_CHANNEL_FINAL,
        )
        c_mid, l_mid = committer.collect([completed_item], width=72)
        self.assertEqual(c_mid, [])
        self.assertIn('Beta tail done.', fragments_plain_text(l_mid))

        durable = ChatEntry(
            key='reply-m',
            role='assistant',
            text='Alpha block.\n\n\nBeta tail done.',
            created_at=102.0,
            label='Plumb',
            kind='dialogue_reply',
            streaming=False,
            content_format='plain_text',
            response_format=RESPONSE_FORMAT_NATIVE_V3,
        )
        c2, l2 = committer.collect([durable], width=72)
        plain2 = fragments_plain_text(c2)
        self.assertIn('Beta tail done.', plain2)
        self.assertNotIn('补充更新', plain2)
        self.assertEqual(l2, [])

        # 2. legacy_json_v1 must unwrap public_message and NEVER leak raw JSON
        legacy = ChatEntry(
            key='legacy-1',
            role='assistant',
            text='{"reply": "Decoded human answer", "inputs": []}',
            created_at=103.0,
            label='Plumb',
            kind='message',
            streaming=False,
            content_format=None,
            response_format='legacy_json_v1',
        )
        c_leg, _ = committer.collect([legacy], width=72)
        plain_leg = fragments_plain_text(c_leg)
        self.assertIn('Decoded human answer', plain_leg)
        self.assertNotIn('"inputs"', plain_leg)

    def test_progressive_committer_skips_legacy_host_progress_and_orders_multi_item_siblings(self):
        committer = ProgressiveScrollbackCommitter()
        # Legacy host_progress & leader_input entries must NEVER double-print into new TUI scrollback
        legacy_prog = ChatEntry(
            key='prog-1', role='assistant', text='前置事实已取得，专家报告仍须验收',
            created_at=1.0, label='研究进展', kind='host_progress', streaming=False,
        )
        legacy_li = ChatEntry(
            key='li-1', role='assistant', text='对你的补充 msg-1 · 已记录',
            created_at=2.0, label='Plumb', kind='leader_input', streaming=False,
        )
        c_skip, l_skip = committer.collect([legacy_prog, legacy_li], width=72)
        self.assertEqual(c_skip, [])
        self.assertEqual(l_skip, [])

        # Multi-item native_text_v3: single-paragraph item-1 followed by multi-paragraph item-2
        item1_done = ChatEntry(
            key='rep-x:native:1', role='assistant', text='First short item without blank line.',
            created_at=10.0, label='Plumb', kind='message', streaming=False,
            message_phase=None, response_format=RESPONSE_FORMAT_NATIVE_V3,
            reply_id='rep-x', stream_channel=STREAM_CHANNEL_FINAL,
        )
        c_a, l_a = committer.collect([item1_done], width=72)
        self.assertEqual(c_a, [])
        self.assertIn('First short item without blank line.', fragments_plain_text(l_a))

        item2_stream = ChatEntry(
            key='rep-x:native:2', role='assistant', text='Second item block A.\n\nSecond item block B',
            created_at=11.0, label='Plumb', kind='message', streaming=True,
            message_phase='final', response_format=RESPONSE_FORMAT_NATIVE_V3,
            reply_id='rep-x', stream_channel=STREAM_CHANNEL_FINAL,
        )
        c_b, l_b = committer.collect([item1_done, item2_stream], width=72)
        plain_b = fragments_plain_text(c_b)
        # item-1 MUST be flushed to scrollback BEFORE item-2's first closed block!
        self.assertLess(
            plain_b.index('First short item without blank line.'),
            plain_b.index('Second item block A.'),
        )
        self.assertIn('Second item block B', fragments_plain_text(l_b))

        durable_x = ChatEntry(
            key='rep-x', role='assistant',
            text='First short item without blank line.\n\nSecond item block A.\n\nSecond item block B done.',
            created_at=12.0, label='Plumb', kind='dialogue_reply', streaming=False,
            content_format='plain_text', response_format=RESPONSE_FORMAT_NATIVE_V3,
        )
        c_c, l_c = committer.collect([item1_done, durable_x], width=72)
        plain_c = fragments_plain_text(c_c)
        self.assertIn('Second item block B done.', plain_c)
        self.assertNotIn('补充更新', plain_c)
        self.assertNotIn('First short item', plain_c)
        self.assertEqual(l_c, [])

    def test_settled_structured_replies_with_repaired_colons_missing_prefix_or_retry_never_crash_tui(self):
        from plumb.cli.expert_content import timeline_blocks
        from plumb.cli.terminal_render import public_fragments, public_message
        from plumb.executor.structured_output import OutputFormatError, parse_object_with_span

        # 1. Exact crash regression: colon-repaired JSON accepted by parse_object must never raise in public_fragments
        colon_repaired = (
            '{"work_order_id": "wo-1", "status": "complete", '
            '"findings", ["Confirmed route bypass"], '
            '"open_items" ["Check sibling route"], '
            '"reason"： "fullwidth and comma colons"}'
        )
        committer = ProgressiveScrollbackCommitter()
        entry_colon = ChatEntry(
            key='exp-colon-1',
            role='assistant',
            text=colon_repaired,
            created_at=200.0,
            agent_id='agent-1',
            label='vuln_auth',
            kind='message',
            streaming=False,
        )
        commits, live = committer.collect([entry_colon], width=80)
        plain = fragments_plain_text(commits)
        self.assertEqual(live, [])
        self.assertIn('Confirmed route bypass', plain)
        self.assertIn('Check sibling route', plain)
        self.assertIn('专家已提交研究结果', plain)
        self.assertNotIn('"reason"', plain)

        # 2. Fenced + prefix + suffix + multiple colon repairs (omitted, comma, fullwidth)
        fenced_repaired = (
            'Preliminary note.\n'
            '```json\n'
            '{"progress_narrative"： "Proceed with auth audit", '
            '"next_work_orders" [{"profile_id": "auth_auditor", "goal", "Audit token validation"}]}\n'
            '```\n'
            'Closing note.'
        )
        parts = public_fragments(fenced_repaired, streaming=False)
        self.assertEqual(parts[0], (('prefix',), 'Preliminary note.'))
        self.assertIn((('progress_narrative',), 'Lead 提议（是否执行以宿主接纳结果为准）：Proceed with auth audit'), parts)
        self.assertIn((('next_work_orders', 0, 'profile_id'), '计划调用专家：auth_auditor'), parts)
        self.assertIn((('next_work_orders', 0, 'goal'), '- Audit token validation'), parts)
        self.assertEqual(parts[-1], (('suffix',), 'Closing note.'))
        msg = public_message(fenced_repaired, streaming=False)
        self.assertIn('Preliminary note.', msg)
        self.assertIn('Proceed with auth audit', msg)
        self.assertIn('Closing note.', msg)
        self.assertNotIn('next_work_orders', msg)

        # 3. Bare object with colon repair AND trailing prose (Extra data fallthrough)
        bare_trailing = '\ufeff{"work_order_id": "wo-2", "findings" ["Observed header leak"]}\nExtra summary.'
        parts_bt = public_fragments(bare_trailing, streaming=False)
        self.assertFalse(any(path == ('prefix',) for path, _ in parts_bt))
        self.assertIn((('findings', 0), '- 观察：Observed header leak'), parts_bt)
        self.assertEqual(parts_bt[-1], (('suffix',), 'Extra summary.'))

        # Conflicting second object after colon repair must remain rejected
        with self.assertRaises(OutputFormatError):
            parse_object_with_span('{"work_order_id" "wo-1"} {"work_order_id": "wo-2"}')

        # 4. Missing opening '{"' prefix after prose must unwrap cleanly without crashing or leaking JSON
        missing_prefix = (
            'Summary before JSON.\n'
            'work_order_id": "wo-3", "status": "complete", "findings": ["Missing brace recovered"]}'
        )
        parts_mp = public_fragments(missing_prefix, streaming=False)
        self.assertEqual(parts_mp[0], (('prefix',), 'Summary before JSON.'))
        self.assertIn((('findings', 0), '- 观察：Missing brace recovered'), parts_mp)
        self.assertFalse(any(path == ('suffix',) for path, _ in parts_mp))

        # 5. Provider retry partial fragment + complete object must not duplicate fields or leak second JSON in suffix
        retry_text = (
            'Intro.\n'
            '{"work_order_id": "wo-4", "findings": ["Only once"]}\n'
            '{"work_order_id": "wo-4", "status": "complete", "findings": ["Only once"], "open_items": []}\n'
            'Outro.'
        )
        parts_retry = public_fragments(retry_text, streaming=False)
        self.assertEqual(parts_retry[0], (('prefix',), 'Intro.'))
        self.assertEqual(
            sum(1 for path, _ in parts_retry if path == ('findings', 0)),
            1,
        )
        self.assertEqual(parts_retry[-1], (('suffix',), 'Outro.'))
        self.assertNotIn('"open_items"', public_message(retry_text, streaming=False))

        # 6. Twin bug in expert_content.timeline_blocks (_reply_markdown) must render all 4 cases cleanly
        agent = {'agent_id': 'agent-1', 'expert_id': 'vuln_auth', 'work_orders': []}
        expert_entries = [
            entry_colon,
            ChatEntry(key='exp-fenced', role='assistant', text=fenced_repaired, created_at=201.0,
                      agent_id='agent-1', label='vuln_auth', kind='message', streaming=False),
            ChatEntry(key='exp-mp', role='assistant', text=missing_prefix, created_at=202.0,
                      agent_id='agent-1', label='vuln_auth', kind='message', streaming=False),
            ChatEntry(key='exp-retry', role='assistant', text=retry_text, created_at=203.0,
                      agent_id='agent-1', label='vuln_auth', kind='message', streaming=False),
        ]
        blocks = timeline_blocks(agent, expert_entries)
        rendered_md = '\n'.join(block['markdown'] for block in blocks)
        self.assertIn('Confirmed route bypass', rendered_md)
        self.assertIn('Proceed with auth audit', rendered_md)
        self.assertIn('Missing brace recovered', rendered_md)
        self.assertIn('Only once', rendered_md)
        self.assertIn('Outro.', rendered_md)
        self.assertNotIn('"open_items": []', rendered_md)


if __name__ == '__main__':
    unittest.main()
