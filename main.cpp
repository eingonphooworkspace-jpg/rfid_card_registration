#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <Adafruit_PN532.h>
#include <EEPROM.h>

// ========== HARDWARE CONFIG ==========
#define PN532_IRQ   2
#define PN532_RESET 3
LiquidCrystal_I2C lcd(0x27, 16, 2);
Adafruit_PN532 nfc(PN532_IRQ, PN532_RESET);

// ========== SECURITY & SYSTEM ID ==========
const uint8_t SYSTEM_ID[4] = {0xA5, 0x3C, 0x77, 0xE1};   // Your 4‑byte system identifier
const uint8_t XOR_KEY[16]  = "THEPHA";         // 16‑byte XOR key
const uint8_t DEFAULT_KEY[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};

// Data blocks (sector 1, blocks 4 & 5)
const uint8_t BLOCK_NEW_ID    = 4;   // 16 bytes, first 4 = card ID
const uint8_t BLOCK_ENCRYPTED = 5;   // 16 bytes, encrypted binding

// EEPROM address for next card ID
const int EEPROM_NEXT_ID_ADDR = 0;

// ========== HELPER FUNCTIONS ==========
void showMessage(const char* line1, const char* line2) {
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print(line1);
  lcd.setCursor(0, 1);
  lcd.print(line2);
  Serial.println(line1);
  Serial.println(line2);
}

// Simple XOR in place
void xorCrypt(uint8_t *data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    data[i] ^= XOR_KEY[i % 16];
  }
}

// Wait for a card (blocking), returns UID and length
bool waitForCard(uint8_t *uid, uint8_t *uidLen) {
  while (1) {
    if (nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, uid, uidLen, 2000)) {
      return true;
    }
    // Show waiting message every 2 seconds
    static unsigned long lastMsg = 0;
    if (millis() - lastMsg > 2000) {
      showMessage("Present card", "to program/read");
      lastMsg = millis();
    }
    delay(500);
  }
}

// Wait for card removal (no card detected for 2 seconds)
void waitForCardRemoval() {
  showMessage("Remove card", "waiting...");
  uint8_t uid[7];
  uint8_t uidLen;
  while (1) {
    bool present = nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, uid, &uidLen, 500);
    if (!present) {
      delay(1000);  // debounce
      // double check
      present = nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, uid, &uidLen, 500);
      if (!present) break;
    }
    delay(200);
  }
  showMessage("Ready", "Next card");
  delay(1000);
}

// Write 16 bytes to a block (must be authenticated)
bool writeBlock(uint8_t blockNum, uint8_t *data) {
  if (nfc.mifareclassic_WriteDataBlock(blockNum, data)) {
    Serial.print("Block "); Serial.print(blockNum); Serial.println(" written.");
    return true;
  }
  Serial.print("Write failed on block "); Serial.println(blockNum);
  return false;
}

// Read 16 bytes from a block
bool readBlock(uint8_t blockNum, uint8_t *buffer) {
  if (nfc.mifareclassic_ReadDataBlock(blockNum, buffer)) {
    return true;
  }
  Serial.print("Read failed on block "); Serial.println(blockNum);
  return false;
}

// Authenticate to sector 1 using default key
bool authenticateSector1(uint8_t *uid, uint8_t uidLen) {
  return nfc.mifareclassic_AuthenticateBlock(uid, uidLen, BLOCK_NEW_ID, 0, (uint8_t*)DEFAULT_KEY);
}

// ========== CARD PROCESSING ==========
// Returns true if card is already programmed (valid binding)
bool isCardProgrammed(uint8_t *uid, uint8_t uidLen, uint32_t *foundCardId) {
  // Read both blocks
  uint8_t storedIdBlock[16], storedBinding[16];
  if (!readBlock(BLOCK_NEW_ID, storedIdBlock)) return false;
  if (!readBlock(BLOCK_ENCRYPTED, storedBinding)) return false;

  // Decrypt binding
  xorCrypt(storedBinding, 16);
  
  // Build expected binding plaintext: UID (first uidLen bytes) + SYSTEM_ID + zero padding
  uint8_t expectedBinding[16] = {0};
  memcpy(expectedBinding, uid, uidLen);
  memcpy(expectedBinding + uidLen, SYSTEM_ID, 4);
  
  // Compare
  if (memcmp(expectedBinding, storedBinding, 16) != 0) return false;
  
  // Valid – extract card ID (first 4 bytes of storedIdBlock)
  *foundCardId = *(uint32_t*)storedIdBlock;
  return true;
}

// Program a new card: write new ID and encrypted binding
bool programNewCard(uint8_t *uid, uint8_t uidLen, uint32_t newCardId) {
  // Build binding plaintext
  uint8_t bindingPlain[16] = {0};
  memcpy(bindingPlain, uid, uidLen);
  memcpy(bindingPlain + uidLen, SYSTEM_ID, 4);
  
  // Encrypt
  uint8_t bindingEncrypted[16];
  memcpy(bindingEncrypted, bindingPlain, 16);
  xorCrypt(bindingEncrypted, 16);
  
  // Build ID block (first 4 bytes = newCardId, rest zeros)
  uint8_t idBlock[16] = {0};
  memcpy(idBlock, &newCardId, 4);
  
  // Write blocks
  if (!writeBlock(BLOCK_NEW_ID, idBlock)) return false;
  if (!writeBlock(BLOCK_ENCRYPTED, bindingEncrypted)) return false;
  
  // Verify write
  uint8_t verifyId[16], verifyBinding[16];
  if (!readBlock(BLOCK_NEW_ID, verifyId)) return false;
  if (!readBlock(BLOCK_ENCRYPTED, verifyBinding)) return false;
  
  if (memcmp(idBlock, verifyId, 16) != 0) return false;
  xorCrypt(verifyBinding, 16);
  if (memcmp(bindingPlain, verifyBinding, 16) != 0) return false;
  
  return true;
}

// ========== SETUP ==========
void setup() {
  Serial.begin(115200);
  Serial.println("\n=== RFID Card Programmer (Loop Mode) ===\n");
  
  lcd.init();
  lcd.backlight();
  showMessage("Initializing...", "PN532 & LCD");
  
  nfc.begin();
  uint32_t version = nfc.getFirmwareVersion();
  if (!version) {
    showMessage("PN532 not found", "Check wiring!");
    while (1);
  }
  nfc.SAMConfig();
  
  // Show system ID briefly
  char sysIdStr[17];
  sprintf(sysIdStr, "Sys: %02X%02X", SYSTEM_ID[0], SYSTEM_ID[1]);
  showMessage("Ready", sysIdStr);
  delay(1500);
  
  // Init EEPROM next card ID if not set
  uint32_t testVal;
  EEPROM.get(EEPROM_NEXT_ID_ADDR, testVal);
  if (testVal == 0xFFFFFFFF || testVal == 0) {
    testVal = 1;
    EEPROM.put(EEPROM_NEXT_ID_ADDR, testVal);
    Serial.println("EEPROM initialised: next ID = 1");
  } else {
    Serial.print("EEPROM next ID: ");
    Serial.println(testVal);
  }
  
  showMessage("Ready", "Place card");
}

// ========== MAIN LOOP ==========
void loop() {
  uint8_t uid[7];
  uint8_t uidLen;
  
  // 1. Wait for a card
  waitForCard(uid, &uidLen);
  
  // Show UID on LCD
  char uidStr[17] = "";
  for (uint8_t i = 0; i < uidLen; i++) {
    sprintf(uidStr + strlen(uidStr), "%02X", uid[i]);
  }
  showMessage("Card detected", uidStr);
  delay(1000);
  
  // 2. Authenticate to sector 1
  if (!authenticateSector1(uid, uidLen)) {
    showMessage("Auth failed!", "Wrong key or card");
    waitForCardRemoval();
    return; // loop again
  }
  
  // 3. Check if card is already programmed
  uint32_t existingCardId = 0;
  bool isProgrammed = isCardProgrammed(uid, uidLen, &existingCardId);
  
  if (isProgrammed) {
    // Already programmed – just show info
    char line2[17];
    sprintf(line2, "ID: %04X", existingCardId);
    showMessage("Already bound", line2);
    Serial.print("Card already programmed with ID: ");
    Serial.println(existingCardId);
    waitForCardRemoval();
    return;
  }
  
  // 4. Not programmed – program it with a new ID
  uint32_t nextId;
  EEPROM.get(EEPROM_NEXT_ID_ADDR, nextId);
  Serial.print("Programming new card with ID: ");
  Serial.println(nextId);
  
  showMessage("Programming...", "");
  if (programNewCard(uid, uidLen, nextId)) {
    // Success: increment EEPROM counter
    nextId++;
    EEPROM.put(EEPROM_NEXT_ID_ADDR, nextId);
    char successMsg[17];
    sprintf(successMsg, "New ID: %04X", nextId - 1);
    showMessage("SUCCESS!", successMsg);
    Serial.print("Card programmed with ID ");
    Serial.println(nextId - 1);
  } else {
    showMessage("PROGRAM FAILED", "Check card");
    Serial.println("Programming failed.");
  }
  
  // 5. Wait for card removal before next operation
  waitForCardRemoval();
}