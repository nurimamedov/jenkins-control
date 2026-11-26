"""Readable views of already validated, redacted protocol responses."""
import json


def _display(value):
    if type(value) is not str:
        value = json.dumps(value, ensure_ascii=True, sort_keys=True)
    return ''.join(char if char.isprintable() else
                   ('\\n' if char == '\n' else '\\u%04x' % ord(char))
                   for char in value)


def render_text(value):
    data = value['data']
    target = value.get('target') or {}
    lines = ['%s: %s%s' % (value['command'], value['status'],
             ' — ' + _display(target['job']) if target.get('job') else '')]
    if data.get('summary'):
        lines.extend('%s: %s' % (key, _display(item))
                     for key, item in sorted(data['summary'].items()))
    for row in data.get('items', []):
        kind = row.get('kind', data.get('kind'))
        if kind == 'log':
            lines.append(_display(row.get('text', '')))
        elif kind in ('status', 'build'):
            lines.append('#%s  %s  %sms  %s' % (row['number'],
                         'BUILDING' if row['building'] else row['result'],
                         row['duration'], _display(row['url'])))
            if row.get('stageError'):
                lines.append('  Stage graph %s (%s)' % (_display(row['stageState']), _display(row['stageError'])))
        elif kind == 'stage' and 'availability' in row:
            status = row['status'] if row['availability'] == 'present' else row['availability']
            duration = '  %sms' % row['durationMillis'] if row['durationMillis'] is not None else ''
            lines.append('#%s  %s  %s%s' % (row['build'], _display(status), _display(row['path']), duration))
        elif kind in ('stages', 'stage') and 'status' in row:
            timing = '  startTimeMillis=%s' % _display(row['startTimeMillis']) if 'startTimeMillis' in row else ''
            lines.append('%s  %s  %sms%s' % (row['status'], _display(row['path']), row['durationMillis'], timing))
        elif kind in ('tests', 'test') and 'status' in row:
            lines.append('%s  %s / %s.%s  %ss' % (row['status'], _display(row['suite']),
                         _display(row['className']), _display(row['name']), row['duration']))
            if row.get('errorDetails'):
                lines.append('  ' + _display(row['errorDetails']))
        else:
            lines.append('  '.join('%s=%s' % (key, _display(item)) for key, item in sorted(row.items())))
    if 'items' not in data:
        lines.append(json.dumps(data, ensure_ascii=True, indent=2, sort_keys=True))
    for section in data.get('sections', []):
        if section['state'] not in ('available', 'not_requested'):
            lines.append('#%s %s: %s (%s)' % (section['build'], section['name'], section['state'], section['reason']))
    if value.get('operationId'):
        lines.append('operationId: ' + _display(value['operationId']))
    for warning in value['warnings']:
        lines.append('Warning: ' + _display(warning))
    for action in value['nextActions']:
        lines.append('Next: ' + _display(action))
    limits = value['limits']
    if limits['omittedItems'] or limits['omittedBytes']:
        lines.append('Omitted: %s items, %s bytes' % (limits['omittedItems'], limits['omittedBytes']))
    return '\n'.join(lines) + '\n'
