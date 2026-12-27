use super::*;
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED};

const TEXT: i32 = 100;
const USER_DATA: i32 = (2 * size_of::<isize>()) as i32;
thread_local! { static DARK: Cell<bool> = const { Cell::new(false) }; }

pub fn use_dark_theme(dark: bool) {
    DARK.set(dark);
}

struct Prompt<'a> {
    title: &'a str,
    text: &'a str,
    question: bool,
    default_no: bool,
    dark: bool,
    background: HBRUSH,
}

fn dialog_text(words: &mut Vec<u16>, value: &str) {
    words.extend(wide(value));
}

fn dword(words: &mut Vec<u16>, value: u32) {
    words.extend([value as u16, (value >> 16) as u16]);
}

fn prompt_template(question: bool, height: u16, scroll: bool) -> Vec<u32> {
    const WIDTH: u16 = 274;
    let mut words = vec![1, 0xffff];
    dword(&mut words, 0);
    dword(&mut words, WS_EX_DLGMODALFRAME);
    dword(
        &mut words,
        WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_CENTER as u32 | DS_SETFONT as u32,
    );
    words.extend([
        if question { 3 } else { 2 },
        0,
        0,
        WIDTH,
        height,
        0,
        0,
        0,
        9,
        400,
        0x0100,
    ]);
    dialog_text(&mut words, "Segoe UI");
    let mut control = |style, bounds: [u16; 4], id, class, label| {
        if words.len() % 2 != 0 {
            words.push(0);
        }
        dword(&mut words, 0);
        dword(&mut words, 0);
        dword(&mut words, style);
        words.extend(bounds);
        dword(&mut words, id);
        words.extend([0xffff, class]);
        dialog_text(&mut words, label);
        words.push(0);
    };
    let body = if scroll {
        WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32
    } else {
        0x80 // SS_NOPREFIX
    };
    control(
        WS_CHILD | WS_VISIBLE | body,
        [12, 12, WIDTH - 24, height - 44],
        TEXT as u32,
        if scroll { 0x81 } else { 0x82 },
        "",
    );
    let button = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32;
    if question {
        control(
            button,
            [WIDTH - 124, height - 26, 54, 16],
            IDYES as u32,
            0x80,
            locale::text(locale::Text::Yes),
        );
        control(
            button,
            [WIDTH - 66, height - 26, 54, 16],
            IDNO as u32,
            0x80,
            locale::text(locale::Text::No),
        );
    } else {
        control(
            button,
            [WIDTH - 66, height - 26, 54, 16],
            IDOK as u32,
            0x80,
            locale::text(locale::Text::Ok),
        );
    }
    if words.len() % 2 != 0 {
        words.push(0);
    }
    words
        .chunks_exact(2)
        .map(|p| u32::from(p[0]) | u32::from(p[1]) << 16)
        .collect()
}

fn prompt_height(owner: HWND, text: &str) -> (u16, bool) {
    unsafe {
        let font = CreateFontW(
            -14,
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            wide("Segoe UI").as_ptr(),
        );
        let target = GetDC(owner);
        let previous = SelectObject(target, font);
        let units = GetDialogBaseUnits();
        let base_x = (units as u16 as i32).max(5);
        let base_y = ((units >> 16) as u16 as i32).max(12);
        let mut area = rect(0, 0, 250 * base_x / 4, 0);
        DrawTextW(
            target,
            wide(text).as_ptr(),
            -1,
            &mut area,
            DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_EDITCONTROL,
        );
        SelectObject(target, previous);
        ReleaseDC(owner, target);
        DeleteObject(font);
        let height = (area.bottom * 8 / base_y + 50).max(76);
        (height.min(235) as u16, height > 235)
    }
}

pub unsafe fn draw_button(dark: bool, item: &DRAWITEMSTRUCT) {
    let selected = item.itemState & ODS_SELECTED != 0;
    let focused = item.itemState & ODS_FOCUS != 0;
    let disabled = item.itemState & ODS_DISABLED != 0;
    let (frame, background, text) = if dark {
        (
            if focused { 116 } else { 70 },
            if selected { 71 } else { 48 },
            if disabled { 128 } else { 239 },
        )
    } else {
        (
            if focused { 112 } else { 182 },
            if selected { 211 } else { 240 },
            if disabled { 152 } else { 28 },
        )
    };
    let brush = GetStockObject(DC_BRUSH) as HBRUSH;
    SetDCBrushColor(item.hDC, rgb(background));
    FillRect(item.hDC, &item.rcItem, brush);
    SetDCBrushColor(item.hDC, rgb(frame));
    FrameRect(item.hDC, &item.rcItem, brush);
    SetTextColor(item.hDC, rgb(text));
    SetBkMode(item.hDC, TRANSPARENT as _);
    let mut buffer = [0u16; 64];
    let length = GetWindowTextW(item.hwndItem, buffer.as_mut_ptr(), buffer.len() as i32);
    let mut area = item.rcItem;
    DrawTextW(
        item.hDC,
        buffer.as_ptr(),
        length,
        &mut area,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_HIDEPREFIX,
    );
}

unsafe extern "system" fn prompt_proc(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> isize {
    if msg == WM_INITDIALOG {
        SetWindowLongPtrW(h, USER_DATA, l);
    }
    let ptr = GetWindowLongPtrW(h, USER_DATA) as *const Prompt<'_>;
    let Some(prompt) = ptr.as_ref() else { return 0 };
    match msg {
        WM_INITDIALOG => {
            let dark = u32::from(prompt.dark);
            DwmSetWindowAttribute(h, 20, &dark as *const _ as _, 4);
            SetWindowTextW(h, wide(prompt.title).as_ptr());
            SetWindowTextW(GetDlgItem(h, TEXT), wide(prompt.text).as_ptr());
            let default = if prompt.question {
                if prompt.default_no {
                    IDNO
                } else {
                    IDYES
                }
            } else {
                IDOK
            };
            SendMessageW(h, DM_SETDEFID, default as _, 0);
            SetFocus(GetDlgItem(h, default));
            0
        }
        WM_CTLCOLORDLG | WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
            SetBkColor(w as HDC, rgb(if prompt.dark { 33 } else { 251 }));
            SetTextColor(w as HDC, rgb(if prompt.dark { 239 } else { 24 }));
            prompt.background as _
        }
        WM_DRAWITEM if l != 0 => {
            draw_button(prompt.dark, &*(l as *const DRAWITEMSTRUCT));
            1
        }
        WM_COMMAND => {
            let button = w as u16 as i32;
            if matches!(button, IDNO | IDYES | IDOK | IDCANCEL) {
                let result = if prompt.question {
                    if button == IDYES {
                        IDYES
                    } else {
                        IDNO
                    }
                } else {
                    IDOK
                };
                EndDialog(h, result as _);
                1
            } else {
                0
            }
        }
        WM_CLOSE => {
            EndDialog(h, if prompt.question { IDNO } else { IDOK } as _);
            1
        }
        _ => 0,
    }
}

pub fn message(owner: HWND, title: &str, body: &str, flags: u32) -> i32 {
    let dark = DARK.get();
    let question = flags & MB_TYPEMASK == MB_YESNO;
    let (height, scroll) = prompt_height(owner, body);
    let template = prompt_template(question, height, scroll);
    unsafe {
        let prompt = Prompt {
            title,
            text: body,
            question,
            default_no: flags & MB_DEFMASK == MB_DEFBUTTON2,
            dark,
            background: CreateSolidBrush(rgb(if dark { 33 } else { 251 })),
        };
        let result = DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            template.as_ptr() as _,
            owner,
            Some(prompt_proc),
            &prompt as *const _ as _,
        );
        DeleteObject(prompt.background);
        if result == -1 {
            MessageBoxW(owner, wide(body).as_ptr(), wide(title).as_ptr(), flags)
        } else {
            result as i32
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_question_defaults_to_no_and_has_themed_controls() {
        unsafe {
            let template = prompt_template(true, 90, false);
            let prompt = Prompt {
                title: "Saturn Uninstaller",
                text: "A test question",
                question: true,
                default_no: true,
                dark: true,
                background: CreateSolidBrush(rgb(33)),
            };
            let dialog = CreateDialogIndirectParamW(
                GetModuleHandleW(null()),
                template.as_ptr() as _,
                null_mut(),
                Some(prompt_proc),
                &prompt as *const _ as _,
            );
            assert!(!dialog.is_null());
            assert_eq!(SendMessageW(dialog, DM_GETDEFID, 0, 0) as u16, IDNO as u16);
            assert_eq!(
                GetWindowLongW(GetDlgItem(dialog, IDYES), GWL_STYLE) & 0x0f,
                BS_OWNERDRAW as i32
            );
            DestroyWindow(dialog);
            DeleteObject(prompt.background);
        }
    }
}
