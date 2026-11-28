"""자산 유형 분류.

유형은 코드에 고정하지 않고 asset_types.json(+ 사용자용 ~/.vulnreport/asset_types.json)에서 읽는다.
정의된 유형에 맞지 않는 자산은 원본의 구분/분류 값으로 새 유형을 자동 생성해 하나로 뭉개지 않는다.
"""
import json
import os
import re
from dataclasses import dataclass

_HERE = os.path.dirname(os.path.abspath(__file__))
_BUILTIN = os.path.join(_HERE, "asset_types.json")
# 사용자 정의 유형: 환경변수 VULNREPORT_CONFIG 폴더 또는 ~/.vulnreport/ 아래의 asset_types.json (설치 폴더를 건드리지 않는다)
_USER = os.path.join(os.environ.get("VULNREPORT_CONFIG") or os.path.join(os.path.expanduser("~"), ".vulnreport"), "asset_types.json")
TEXT_FIELDS = ("os", "subcategory", "category", "group")


@dataclass
class AssetType:
    key: str
    label: str
    keywords: re.Pattern | None
    sheet_hints: re.Pattern | None
    template_hints: re.Pattern | None
    fallback: bool = False


def _rx(s):
    return re.compile(s, re.I) if s else None


def load_types() -> list:
    """기본 정의 + 사용자 정의. 사용자 정의는 같은 key면 덮어쓰고, 새 key면 우선순위 앞에 추가."""
    with open(_BUILTIN, encoding="utf-8") as f:
        defs = json.load(f)["types"]
    if os.path.exists(_USER):
        with open(_USER, encoding="utf-8") as f:
            custom = json.load(f).get("types", [])
        by_key = {d["key"]: d for d in defs}
        added = []
        for d in custom:
            if d["key"] in by_key:
                by_key[d["key"]].update(d)
            else:
                added.append(d)
        defs = added + defs
    return [AssetType(d["key"], d.get("label", d["key"]), _rx(d.get("keywords")),
                      _rx(d.get("sheet_hints")), _rx(d.get("template_hints")), bool(d.get("fallback")))
            for d in defs]


TYPES = load_types()
LABELS = {t.key: t.label for t in TYPES}


def _text(asset: dict) -> str:
    return " ".join(str(asset.get(f) or "") for f in TEXT_FIELDS)


def classify(asset: dict, sheet_name: str = "") -> tuple:
    """(유형 key, 유형 label). 정의된 유형에 없으면 ('etc:<구분값>', '<구분값>')."""
    text = _text(asset)
    hinted = [t for t in TYPES if t.sheet_hints and t.sheet_hints.search(sheet_name or "")]
    if hinted:  # 시트 이름이 유형을 말해주는 경우(DBMS 시트, 보안및네트워크장비 시트 등)
        for t in hinted:
            if t.keywords and t.keywords.search(text):
                return t.key, t.label
        pick = next((t for t in hinted if t.fallback), hinted[0])
        return pick.key, pick.label
    for t in TYPES:
        if t.keywords and t.keywords.search(text):
            return t.key, t.label
    return _unclassified(asset)


def classify_all(asset: dict, sheet_name: str = "") -> list:
    """자산이 속한 모든 유형 [(key, label), ...] (첫 번째가 대표 유형).
    예: WAS가 올라간 Linux 서버는 서버(Unix/Linux)와 WEB/WAS 보고서 둘 다 대상이다."""
    primary = classify(asset, sheet_name)
    out = [primary]
    hinted = any(t.sheet_hints and t.sheet_hints.search(sheet_name or "") for t in TYPES)
    if not hinted:   # 시트 이름이 유형을 확정한 경우(DBMS 시트 등)는 단일 유형
        text = _text(asset)
        for t in TYPES:
            if t.keywords and t.keywords.search(text) and (t.key, t.label) not in out:
                out.append((t.key, t.label))
    return out


def _unclassified(asset: dict) -> tuple:
    # 정의에 없는 자산: 원본에 적힌 구분/분류 값 그대로 새 유형으로 취급
    name = next((str(asset[f]).strip() for f in ("subcategory", "category", "group", "os")
                 if asset.get(f) and str(asset[f]).strip()), "미분류")
    name = re.sub(r"\s+", " ", name.replace("\n", " "))
    return f"etc:{name}", name


def matches_spec(asset: dict, spec: str) -> bool:
    """보고서 대상 유형 지정(spec)에 자산이 해당하는지. spec은 유형 key, 유형명, 또는 자유 키워드."""
    spec_l = spec.strip().lower()
    names = {asset["_type"].lower(), asset["_type_label"].lower()}
    for k, l in asset.get("_types", []):          # 여러 유형에 동시에 속할 수 있음
        names |= {k.lower(), l.lower()}
    if spec_l in names:
        return True
    if spec_l in LABELS or spec_l in {l.lower() for l in LABELS.values()}:
        return False  # 등록된 유형명을 정확히 지정했으면 그 유형만
    # 등록되지 않은 자유 입력: 자산의 어떤 분류 값에든 포함되면 대상
    blob = (_text(asset) + " " + asset["_type_label"] + " " + str(asset.get("_sheet", ""))).lower()
    return spec_l in blob


def label_of(spec: str) -> str:
    for t in TYPES:
        if spec.strip().lower() in (t.key.lower(), t.label.lower()):
            return t.label
    return spec


def infer_template_type(template_name: str, sheet_names: list, sample_texts: list):
    """보고서 양식이 어떤 유형용인지 추정 (파일명, 시트명, 자산시트에 미리 적힌 값). 못 찾으면 None."""
    # 파일명이 가장 믿을 만하므로 먼저, 그다음 시트명/미리 적힌 값까지 넓혀서 찾는다
    for blob in (template_name, " ".join([template_name, *sheet_names, *map(str, sample_texts)])):
        for t in TYPES:
            if t.template_hints and t.template_hints.search(blob):
                return t.key
    return None
