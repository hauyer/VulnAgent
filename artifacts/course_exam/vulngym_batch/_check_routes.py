import sys
sys.path.insert(0, 'src')
from pathlib import Path
from vulnagent.benchmark.course_vulngym_batch import CourseVulnGymBatchRunner as R
# find adk source root
import glob
caches = glob.glob(r'artifacts/course_exam/vulngym_batch/source_cache/google__adk-python__*')
print('caches:', caches)
for c in caches:
    root = Path(c) / 'extracted'
    for sub in root.iterdir():
        fp = sub / 'src' / 'google' / 'adk' / 'cli' / 'adk_web_server.py'
        if fp.exists():
            print('found', fp)
            lines = R._route_decorator_lines(sub, 'src/google/adk/cli/adk_web_server.py')
            print('route decorator lines:', len(lines))
            print(lines)
            break
