export function isFdiToothNumber(value: number): boolean {
  const quadrant = Math.floor(value / 10);
  const position = value % 10;
  return (
    ([1, 2, 3, 4].includes(quadrant) && position >= 1 && position <= 8) ||
    ([5, 6, 7, 8].includes(quadrant) && position >= 1 && position <= 5)
  );
}
