"""Core interactive slash commands (zero F-keys, zero UUID transcription)."""

COMMANDS = {
    '/new': '开始新会话',
    '/resume': '从列表选择并打开历史会话',
    '/goal': '设定持续推进并验收的研究目标',
    '/inspect': '打开全屏详细检视台（也可按 Ctrl+O / Ctrl+G）',
    '/report': '在检视台查看完整结算与研究报告',
    '/config': '打开目录读取授权配置卡片',
    '/continue': '继续已暂停的研究任务',
    '/stop': '彻底停止当前研究任务并清理环境',
    '/exit': '安全清理环境并退出',
}


def known_command(text):
    words = text.split(maxsplit=1)
    return bool(words and words[0] in COMMANDS)

