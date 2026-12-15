#include "hid_keymap.hpp"

namespace hive::input {

uint16_t hid_usage_to_win_vk(uint32_t usage) {
    // Letters A-Z: HID 0x04..0x1D -> VK 'A'..'Z' (0x41..0x5A)
    if (usage >= 0x04U && usage <= 0x1DU) {
        return static_cast<uint16_t>(0x41U + (usage - 0x04U));
    }
    // Digits 1-9: HID 0x1E..0x26 -> VK '1'..'9' (0x31..0x39)
    if (usage >= 0x1EU && usage <= 0x26U) {
        return static_cast<uint16_t>(0x31U + (usage - 0x1EU));
    }
    // Digit 0: HID 0x27 -> VK '0' (0x30)
    if (usage == 0x27U) {
        return 0x30U;
    }
    // F1-F12: HID 0x3A..0x45 -> VK_F1..VK_F12 (0x70..0x7B)
    if (usage >= 0x3AU && usage <= 0x45U) {
        return static_cast<uint16_t>(0x70U + (usage - 0x3AU));
    }

    switch (usage) {
        case 0x28U: return 0x0DU;  // Enter -> VK_RETURN
        case 0x29U: return 0x1BU;  // Escape -> VK_ESCAPE
        case 0x2AU: return 0x08U;  // Backspace -> VK_BACK
        case 0x2BU: return 0x09U;  // Tab -> VK_TAB
        case 0x2CU: return 0x20U;  // Space -> VK_SPACE
        case 0x2DU: return 0xBDU;  // - / _ -> VK_OEM_MINUS
        case 0x2EU: return 0xBBU;  // = / + -> VK_OEM_PLUS
        case 0x2FU: return 0xDBU;  // [ / { -> VK_OEM_4
        case 0x30U: return 0xDDU;  // ] / } -> VK_OEM_6
        case 0x31U: return 0xDCU;  // \ / | -> VK_OEM_5
        case 0x33U: return 0xBAU;  // ; / : -> VK_OEM_1
        case 0x34U: return 0xDEU;  // ' / " -> VK_OEM_7
        case 0x35U: return 0xC0U;  // ` / ~ -> VK_OEM_3
        case 0x36U: return 0xBCU;  // , / < -> VK_OEM_COMMA
        case 0x37U: return 0xBEU;  // . / > -> VK_OEM_PERIOD
        case 0x38U: return 0xBFU;  // / / ? -> VK_OEM_2
        case 0x39U: return 0x14U;  // Caps Lock -> VK_CAPITAL
        case 0x49U: return 0x2DU;  // Insert -> VK_INSERT
        case 0x4AU: return 0x24U;  // Home -> VK_HOME
        case 0x4BU: return 0x21U;  // Page Up -> VK_PRIOR
        case 0x4CU: return 0x2EU;  // Delete Forward -> VK_DELETE
        case 0x4DU: return 0x23U;  // End -> VK_END
        case 0x4EU: return 0x22U;  // Page Down -> VK_NEXT
        case 0x4FU: return 0x27U;  // Right Arrow -> VK_RIGHT
        case 0x50U: return 0x25U;  // Left Arrow -> VK_LEFT
        case 0x51U: return 0x28U;  // Down Arrow -> VK_DOWN
        case 0x52U: return 0x26U;  // Up Arrow -> VK_UP
        case 0xE0U: return 0xA2U;  // Left Control -> VK_LCONTROL
        case 0xE1U: return 0xA0U;  // Left Shift -> VK_LSHIFT
        case 0xE2U: return 0xA4U;  // Left Alt -> VK_LMENU
        case 0xE3U: return 0x5BU;  // Left GUI -> VK_LWIN
        case 0xE4U: return 0xA3U;  // Right Control -> VK_RCONTROL
        case 0xE5U: return 0xA1U;  // Right Shift -> VK_RSHIFT
        case 0xE6U: return 0xA5U;  // Right Alt -> VK_RMENU
        case 0xE7U: return 0x5CU;  // Right GUI -> VK_RWIN
        default: return 0U;
    }
}

int32_t hid_usage_to_mac_keycode(uint32_t usage) {
    switch (usage) {
        // Letters A-Z (Carbon HIToolbox kVK_ANSI_*)
        case 0x04U: return 0x00;  // A
        case 0x05U: return 0x0B;  // B
        case 0x06U: return 0x08;  // C
        case 0x07U: return 0x02;  // D
        case 0x08U: return 0x0E;  // E
        case 0x09U: return 0x03;  // F
        case 0x0AU: return 0x05;  // G
        case 0x0BU: return 0x04;  // H
        case 0x0CU: return 0x22;  // I
        case 0x0DU: return 0x26;  // J
        case 0x0EU: return 0x28;  // K
        case 0x0FU: return 0x25;  // L
        case 0x10U: return 0x2E;  // M
        case 0x11U: return 0x2D;  // N
        case 0x12U: return 0x1F;  // O
        case 0x13U: return 0x23;  // P
        case 0x14U: return 0x0C;  // Q
        case 0x15U: return 0x0F;  // R
        case 0x16U: return 0x01;  // S
        case 0x17U: return 0x11;  // T
        case 0x18U: return 0x20;  // U
        case 0x19U: return 0x09;  // V
        case 0x1AU: return 0x0D;  // W
        case 0x1BU: return 0x07;  // X
        case 0x1CU: return 0x10;  // Y
        case 0x1DU: return 0x06;  // Z

        // Digits 1-0
        case 0x1EU: return 0x12;  // 1
        case 0x1FU: return 0x13;  // 2
        case 0x20U: return 0x14;  // 3
        case 0x21U: return 0x15;  // 4
        case 0x22U: return 0x17;  // 5
        case 0x23U: return 0x16;  // 6
        case 0x24U: return 0x1A;  // 7
        case 0x25U: return 0x1C;  // 8
        case 0x26U: return 0x19;  // 9
        case 0x27U: return 0x1D;  // 0

        // Control & punctuation
        case 0x28U: return 0x24;  // Return
        case 0x29U: return 0x35;  // Escape
        case 0x2AU: return 0x33;  // Delete (Backspace)
        case 0x2BU: return 0x30;  // Tab
        case 0x2CU: return 0x31;  // Space
        case 0x2DU: return 0x1B;  // Minus
        case 0x2EU: return 0x18;  // Equal
        case 0x2FU: return 0x21;  // LeftBracket
        case 0x30U: return 0x1E;  // RightBracket
        case 0x31U: return 0x2A;  // Backslash
        case 0x33U: return 0x29;  // Semicolon
        case 0x34U: return 0x27;  // Quote
        case 0x35U: return 0x32;  // Grave
        case 0x36U: return 0x2B;  // Comma
        case 0x37U: return 0x2F;  // Period
        case 0x38U: return 0x2C;  // Slash
        case 0x39U: return 0x39;  // CapsLock

        // Function keys F1-F12
        case 0x3AU: return 0x7A;  // F1
        case 0x3BU: return 0x78;  // F2
        case 0x3CU: return 0x63;  // F3
        case 0x3DU: return 0x76;  // F4
        case 0x3EU: return 0x60;  // F5
        case 0x3FU: return 0x61;  // F6
        case 0x40U: return 0x62;  // F7
        case 0x41U: return 0x64;  // F8
        case 0x42U: return 0x65;  // F9
        case 0x43U: return 0x6D;  // F10
        case 0x44U: return 0x67;  // F11
        case 0x45U: return 0x6F;  // F12

        // Navigation & Arrows
        case 0x4AU: return 0x73;  // Home
        case 0x4BU: return 0x74;  // PageUp
        case 0x4CU: return 0x75;  // ForwardDelete
        case 0x4DU: return 0x77;  // End
        case 0x4EU: return 0x79;  // PageDown
        case 0x4FU: return 0x7C;  // RightArrow
        case 0x50U: return 0x7B;  // LeftArrow
        case 0x51U: return 0x7D;  // DownArrow
        case 0x52U: return 0x7E;  // UpArrow

        // Modifiers
        case 0xE0U: return 0x3B;  // Left Control
        case 0xE1U: return 0x38;  // Left Shift
        case 0xE2U: return 0x3A;  // Left Option
        case 0xE3U: return 0x37;  // Left Command
        case 0xE4U: return 0x3E;  // Right Control
        case 0xE5U: return 0x3C;  // Right Shift
        case 0xE6U: return 0x3D;  // Right Option
        case 0xE7U: return 0x36;  // Right Command
        default: return -1;
    }
}

}  // namespace hive::input
