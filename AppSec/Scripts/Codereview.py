import os
import re


LOG_PATTERN = re.compile(
    r'\b(log|logger|LOGGER)\.(info|debug|error|warn|trace|fatal)\s*\('
    r'(?=[\s\S]*?\b(?:id|user|user-id|login|login-id)\b)'
    r'[\s\S]*?\);',
    re.IGNORECASE
)

def review_logs(file_path):
    """grabs all places where looging is done"""

    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
            for match in LOG_PATTERN.findall(content):
                yield match[0], match[1]

    except Exception as e:
        print(f'error reading {file_path}')
        

    pass

def scan_java_directory(source_dir):
    """Recusrively walks through directories and perform review operations"""
    logs = []

    print(os.walk(source_dir))

    for root, _, files in os.walk(source_dir):
        for file in files:
            if file.endswith('.java'):
                file_path  = os.path.join(root, file)

                for level, message in review_logs(file_path):
                    logs.append({
                        'file': file_path,
                        'level': level.upper(),
                        'message': message.strip()
                    })

    return logs



if __name__ == "__main__":

    # path to folder which needs to be scanned
    # SOURCE_DIR = r"C:\path\to\folder"
    SOURCE_DIR = './src'

    items = scan_java_directory(SOURCE_DIR)
    print(items)


    # for key, val in items:
    #     print(key, val)

