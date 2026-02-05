# gedit_recover.py

[![GitHub](https://img.shields.io/github/license/onionmixer/gedit-recover)](https://github.com/onionmixer/gedit-recover)

**Repository:** https://github.com/onionmixer/gedit-recover

gedit 프로세스의 ELF core dump 파일에서 열려있던 탭의 텍스트를 복구하는 도구.

GTK3 내부의 `GtkTextBTree` 자료구조를 직접 추적하여 탭 단위로 원본 줄 순서를 유지한 채 텍스트를 복원한다.

## 요구사항

- Python 3.6+
- Linux x86_64
- 외부 라이브러리 불필요 (표준 라이브러리만 사용)

## 사용법

```bash
# 기본 사용 — 탭 단위 복구
python3 gedit_recover.py core_dump_file

# 출력 디렉토리 지정
python3 gedit_recover.py core_dump_file -o ./output

# GIO 파일 버퍼도 함께 스캔 (BTree 외 대형 텍스트 블록)
python3 gedit_recover.py core_dump_file --scan-buffers

# 디버그 출력
python3 gedit_recover.py core_dump_file -v

# char_type_ptr 수동 지정 (자동 탐지 실패 시)
python3 gedit_recover.py core_dump_file --char-type-ptr 0x76f126c17580
```

### 옵션

| 옵션 | 설명 |
|------|------|
| `-o`, `--output` | 출력 디렉토리 (기본값: `./recovered`) |
| `-v`, `--verbose` | 상세 디버그 메시지 출력 |
| `--scan-buffers` | GIO 파일 로딩 버퍼 추가 스캔 |
| `--char-type-ptr` | GtkTextCharType 포인터 직접 지정 (16진수) |

### 출력

```
tab1.txt   — 가장 큰 탭
tab2.txt   — 두 번째 큰 탭
...
tabN.txt   — 가장 작은 탭
```

`--scan-buffers` 사용 시 `buffer1.txt`, `buffer2.txt`, ... 도 함께 생성된다.

## Core Dump 생성 방법

gedit 프로세스가 실행 중일 때:

```bash
# PID 확인
pidof gedit

# core dump 생성 (프로세스 중단 없음)
gcore -o gedit_core $(pidof gedit)

# 또는 gdb 사용
gdb -batch -ex "attach $(pidof gedit)" -ex "gcore gedit_core" -ex detach
```

## 동작 원리

### 복구 파이프라인

```
Phase 1  ELF64 파싱         LOAD 세그먼트에서 가상주소 ↔ 파일오프셋 매핑 구축
Phase 2  char_type_ptr 탐지  힙 스캔으로 GtkTextCharType 정적 포인터 자동 식별
Phase 3  char segment 수집   전체 코어 덤프에서 텍스트 세그먼트 검색
Phase 4  BTree root 탐색     parent=NULL, next=NULL 패턴으로 루트 노드 후보 검색
Phase 5  검증 및 순회         루트에서 top-down BTree 순회로 텍스트 추출
Phase 6  파일 저장            탭별 텍스트를 개별 파일로 출력
```

### GTK3 GtkTextBTree 구조

gedit는 각 탭의 텍스트를 `GtkTextBuffer` → `GtkTextBTree` → `GtkTextBTreeNode` → `GtkTextLine` → `GtkTextLineSegment` 계층 구조로 관리한다.

```
GtkTextBuffer
  └─ GtkTextBTree
       └─ BTreeNode (root, level=2)
            ├─ BTreeNode (level=1)
            │    ├─ BTreeNode (leaf, level=0)
            │    │    ├─ TextLine → [mark_seg] → [char_seg: "첫 번째 줄\n"]
            │    │    ├─ TextLine → [char_seg: "두 번째 줄\n"]
            │    │    └─ TextLine → [char_seg: "\n"]
            │    └─ BTreeNode (leaf, level=0)
            │         └─ ...
            └─ BTreeNode (level=1)
                 └─ ...
```

### 메모리 레이아웃 (x86_64)

**BTreeNode** (56 bytes):
```
offset  0: parent       (8 bytes, ptr)   ← root는 NULL
offset  8: next         (8 bytes, ptr)   ← root는 NULL
offset 16: summary      (8 bytes, ptr)
offset 24: level        (4 bytes, u32)   ← 0=leaf, 1+=internal
offset 28: num_children (4 bytes, u32)
offset 32: num_chars    (4 bytes, u32)
offset 36: num_lines    (4 bytes, u32)
offset 40: children.first (8 bytes, ptr)
offset 48: children.last  (8 bytes, ptr)
```

**TextLine** (24 bytes):
```
offset  0: parent     (8 bytes, ptr → leaf BTreeNode)
offset  8: next       (8 bytes, ptr → next TextLine)
offset 16: segments   (8 bytes, ptr → first segment)
```

**TextLineSegment** (24 + byte_count + 1 bytes):
```
offset  0: type       (8 bytes, ptr → GtkTextCharType)
offset  8: next       (8 bytes, ptr → next segment)
offset 16: char_count (4 bytes, u32)
offset 20: byte_count (4 bytes, u32)
offset 24: body       (byte_count bytes, UTF-8 text)
         : null       (1 byte, 0x00)
```

### char_type_ptr 자동 탐지

모든 char segment는 동일한 정적 포인터(`gtk_text_char_type`)를 `type` 필드에 갖는다. 이 포인터를 자동 탐지하기 위해 다음 조건을 모두 만족하는 구조체를 찾는다:

1. `type` 필드가 유효한 라이브러리 주소 범위 (힙 범위 제외)
2. `byte_count >= char_count > 0`
3. body가 유효한 UTF-8
4. **body가 `\n`으로 끝남** (gedit 텍스트 줄의 핵심 특성)
5. body 뒤에 null 종료자
6. `char_count`가 실제 UTF-8 문자 수와 일치

조건 4, 6이 핵심으로, toggle/mark 등 바이너리 body를 가진 다른 세그먼트 타입(20,000+개)을 걸러내고 실제 텍스트 세그먼트(~400개)만 식별한다.

## 제한사항

- **GTK3 + x86_64 전용**: 구조체 오프셋이 GTK 버전과 아키텍처에 의존
- **BTree에 없는 텍스트**: GIO 파일 로딩 버퍼는 BTree에 포함되지 않음 (`--scan-buffers`로 별도 복구 가능)
- **일부 char segment 누락 가능**: 해제되었거나 재할당된 메모리의 세그먼트는 type_ptr이 덮어씌워져 BTree 순회에서 빠질 수 있음
- **탭 이름 미복원**: "이름 없는 문서" 탭의 원래 제목은 복구 불가

## 실행 예시

```
$ python3 gedit_recover.py gedit_core.14974 -v

[Phase 1] ELF parsed: 559 LOAD segments, 1.58 GB
[Phase 2] Detected char_type_ptr: 0x000076f126c17580 (156 matches in 120 MB sample)
[Phase 3] Found 401 char segments in core dump
[Phase 4] Found 3503 root candidates
[Phase 5] Validated 6 tabs with content

============================================================
 Recovered 6 gedit tab(s)
============================================================
  tab1.txt:  103 lines,   6928 bytes  | 국가 table\n언어 table\n기관 table\n...
  tab2.txt:   82 lines,   4131 bytes  | 화면 메뉴(기능) 및 api document 자료...
  tab3.txt:   73 lines,   2688 bytes  | 전체적으로 미완성인 부분\n\n1. 파일-...
  tab4.txt:   38 lines,   2313 bytes  | DB 접속정보 입니다.\n\npsql -h 192...
  tab5.txt:   27 lines,   1282 bytes  | 작업 대상을 다음의 화면으로 지정합니...
  tab6.txt:   23 lines,    842 bytes  | php artisan db:seed --class="Datab...

Files saved to /home/onion/zz/recovered/
```

## 라이선스

이 프로젝트는 [GNU General Public License v3.0](LICENSE) 하에 배포됩니다.
