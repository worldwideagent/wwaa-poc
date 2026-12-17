"""Clean Python tokens: the keywords beside checks remain separate."""


class Report:
    def __init__(self, checks: list[bool]) -> None:
        self.checks = checks

    def validate(self) -> bool:
        for check in self.checks:
            if not check:
                return False
        return True
