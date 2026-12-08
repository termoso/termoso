import { setLanguage } from "./i18n";

// UI copy is asserted in English: pin the language so the suite does not depend
// on the machine's OS locale (a Spanish machine would otherwise get Spanish).
setLanguage("en");
