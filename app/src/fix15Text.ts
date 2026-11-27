import { getLang } from "./i18n";

const en = {
  profile: "FPKG metadata · fix15", enable: "Use the fix15 APP profile", layout: "Keep the source PlayGo file map, languages and install scenarios.",
  chunks: "Fallback chunk count", chunkHint: "Used when the source has no chunk table. Default 100.",
  languages: "Override PlayGo languages", languageHint: "Leave empty to keep the source layout. An override creates a new language layout.",
  sdk: "SDK version", auto: "From source", plain: "Omit AMPR and PlayGo emulator files", plainHint: "Leave the AMPR index and emulator overrides out of the unpacked output.",
  uds: "Create empty archives for missing UDS data", udsHint: "Each replaced archive appears in the build log.",
  invalid: "Choose a fallback count from 1 to 800.", options: "Profile settings",
  verify: "Verify PKG", select: "Choose a .pkg", passcode: "Package passcode", optional: "Enter a passcode", passwordHint: "Leave empty for the default passcode or enter 32 ASCII characters.",
  quick: "Format", full: "Format and integrity", start: "Verify", rebuild: "Rebuild as FPKG",
  running: "Verification in progress", passed: "Verification passed", queue: "Open queue",
  playgoChunks: "PlayGo chunks", playgoScenarios: "Install scenarios", incompleteMap: "The source PlayGo file map is incomplete.",
  scope: "A full check reads the package and verifies its install metadata.",
};
const ru: typeof en = {
  profile: "Метаданные FPKG · fix15", enable: "Применить профиль APP из fix15", layout: "Сохраняются привязка файлов к частям PlayGo, языки и сценарии установки из исходника.",
  chunks: "Части при отсутствии таблицы", chunkHint: "Используется, когда в исходнике нет таблицы частей. По умолчанию 100.",
  languages: "Заменить языки PlayGo", languageHint: "Пустое поле сохраняет исходную разметку. Список языков создаёт новую разметку.",
  sdk: "Версия SDK", auto: "Из исходника", plain: "Исключить файлы эмуляции AMPR и PlayGo", plainHint: "Убирает индекс AMPR и библиотеки эмуляции после распаковки ресурсов.",
  uds: "Создать пустые архивы для отсутствующих данных UDS", udsHint: "Названия заменённых архивов появятся в журнале.",
  invalid: "Укажи от 1 до 800 частей для случая, когда таблицы нет.", options: "Настройки профиля",
  verify: "Проверка PKG", select: "Выбрать .pkg", passcode: "Код пакета", optional: "Указать код пакета", passwordHint: "Можно оставить пустым или ввести 32 символа ASCII.",
  quick: "Формат", full: "Формат и целостность", start: "Проверить", rebuild: "Пересобрать в FPKG",
  running: "Идёт проверка", passed: "Проверка пройдена", queue: "Открыть очередь",
  playgoChunks: "Части PlayGo", playgoScenarios: "Сценарии установки", incompleteMap: "Карта файлов PlayGo в исходном пакете неполная.",
  scope: "Полная проверка читает пакет и сверяет установочные метаданные.",
};
export const fix15Text = () => getLang() === "ru" ? ru : en;
