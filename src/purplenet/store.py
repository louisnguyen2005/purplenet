"""Bounded, atomic JSON store for the single-operator mock workflow."""

from __future__ import annotations

import json
import os
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TypeVar

import portalocker
from pydantic import BaseModel, ValidationError

from purplenet.errors import PurpleNetError
from purplenet.models import Run, pretty_json_bytes, valid_id

MAX_INPUT_BYTES = 1_000_000
MAX_RUNS = 10_000
T = TypeVar("T", bound=BaseModel)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON number: {value}")


def _parse_json(raw: bytes) -> object:
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
    )


class Store:
    def __init__(self, root: Path):
        self.root = root

    @classmethod
    def init(cls, path: Path) -> Store:
        path.mkdir(parents=True, exist_ok=True)
        store = cls(path.resolve(strict=True))
        for name in ("examples", "runs", "reports", "inputs"):
            directory = store.root / name
            try:
                metadata = directory.lstat()
            except FileNotFoundError:
                try:
                    directory.mkdir()
                except FileExistsError:
                    pass
                metadata = directory.lstat()
            if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
                raise PurpleNetError(f"unsafe state subdirectory: {name}")
        marker = store.root / ".purplenet-state"
        store.prepare_file(marker)
        if not marker.exists():
            store.write_bytes(marker, b"purplenet mock state v1\n")
        return store

    @classmethod
    def open(cls, path: Path) -> Store:
        try:
            root = path.resolve(strict=True)
        except OSError as error:
            raise PurpleNetError(f"open state {path}: {error}") from error
        marker = root / ".purplenet-state"
        try:
            marker_info = marker.lstat()
        except OSError as error:
            raise PurpleNetError("state directory is not initialized") from error
        if not stat.S_ISREG(marker_info.st_mode):
            raise PurpleNetError("state marker must be a regular file")
        for name in ("examples", "runs", "reports", "inputs"):
            directory = root / name
            try:
                metadata = directory.lstat()
            except OSError as error:
                raise PurpleNetError(f"unsafe state subdirectory: {name}") from error
            if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
                raise PurpleNetError(f"unsafe state subdirectory: {name}")
        return cls(root)

    def prepare_file(self, path: Path) -> None:
        try:
            relative = path.relative_to(self.root)
        except ValueError as error:
            raise PurpleNetError("output is outside state directory") from error
        if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
            raise PurpleNetError("output must use normal path components inside state")
        current = self.root
        for part in relative.parts[:-1]:
            current = current / part
            try:
                metadata = current.lstat()
            except FileNotFoundError:
                try:
                    current.mkdir()
                except FileExistsError:
                    metadata = current.lstat()
                else:
                    metadata = current.lstat()
            if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
                raise PurpleNetError("unsafe output directory component")
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            raise PurpleNetError("unsafe output file")

    @contextmanager
    def lock(self) -> Iterator[None]:
        lock_path = self.root / ".lock"
        self.prepare_file(lock_path)
        with portalocker.Lock(str(lock_path), mode="a", flags=portalocker.LOCK_EX):
            yield

    @staticmethod
    def read_json(path: Path) -> object:
        try:
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
                raise PurpleNetError(f"input must be a regular file: {path}")
            with path.open("rb") as file:
                raw = file.read(MAX_INPUT_BYTES + 1)
            if len(raw) > MAX_INPUT_BYTES:
                raise PurpleNetError(f"input exceeds 1 MiB: {path}")
            return _parse_json(raw)
        except PurpleNetError:
            raise
        except (OSError, UnicodeDecodeError, ValueError) as error:
            raise PurpleNetError(f"parse {path}: {error}") from error

    @staticmethod
    def read_json_line(raw: bytes) -> object:
        return _parse_json(raw)

    @classmethod
    def read_model(cls, path: Path, model: type[T]) -> T:
        value = cls.read_json(path)
        try:
            return model.model_validate(value)
        except (ValidationError, TypeError, ValueError) as error:
            raise PurpleNetError(f"parse {path}: {error}") from error

    def write(self, path: Path, value: BaseModel) -> None:
        self.write_bytes(path, pretty_json_bytes(value))

    def write_bytes(self, path: Path, data: bytes) -> None:
        self.prepare_file(path)
        parent = path.parent
        temp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb", prefix=".purplenet-", suffix=".tmp", dir=parent, delete=False
            ) as temporary:
                temp_path = Path(temporary.name)
                temporary.write(data)
                temporary.flush()
                os.fsync(temporary.fileno())
            os.replace(temp_path, path)
            if os.name == "posix":
                directory_fd = os.open(parent, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        except OSError as error:
            if temp_path is not None:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise PurpleNetError(f"write {path}: {error}") from error

    def list_runs(self) -> list[Run]:
        runs: list[Run] = []
        try:
            entries = list((self.root / "runs").iterdir())
        except OSError as error:
            raise PurpleNetError(f"read run inventory: {error}") from error
        for path in entries:
            if path.suffix != ".json":
                continue
            try:
                metadata = path.lstat()
            except OSError as error:
                raise PurpleNetError(f"unsafe run entry: {path.name}") from error
            if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
                raise PurpleNetError("unsafe run entry or run inventory exceeds 10000 files")
            if len(runs) >= MAX_RUNS:
                raise PurpleNetError("unsafe run entry or run inventory exceeds 10000 files")
            run = self.read_model(path, Run)
            if (
                run.schema_version != 1
                or not valid_id(run.id)
                or path.stem != run.id
                or run.updated_unix < run.created_unix
            ):
                raise PurpleNetError(f"invalid stored run: {path}")
            runs.append(run)
        return sorted(runs, key=lambda run: run.id)
