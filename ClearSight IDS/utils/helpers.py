import pandas as pd


def find_column(df: pd.DataFrame, candidates: tuple[str, ...]) -> str | None:
    columns = {str(column).lower(): column for column in df.columns}
    for candidate in candidates:
        if candidate in columns:
            return str(columns[candidate])
    for column in df.columns:
        normalized = str(column).lower()
        if any(candidate in normalized for candidate in candidates):
            return str(column)
    return None