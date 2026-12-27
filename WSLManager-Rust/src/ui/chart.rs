use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{COLORREF, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreatePen, CreateSolidBrush, DeleteDC,
    DeleteObject, DrawTextW, FillRect, FrameRect, LineTo, MoveToEx, Polygon, SelectObject,
    SetBkMode, SetTextColor, DT_LEFT, DT_SINGLELINE, DT_VCENTER, HDC, HFONT, PS_SOLID, SRCCOPY,
    TRANSPARENT,
};

use crate::win32_util::to_wide;

pub fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

#[derive(Clone, Copy)]
pub struct ChartColors {
    pub card_bg: COLORREF,
    pub card_border: COLORREF,
    pub title_text: COLORREF,
    pub axis_text: COLORREF,
    pub grid_line: COLORREF,
    pub line: COLORREF,
    pub fill: COLORREF,
}

/// Renders a crisp, double-buffered real-time line+area chart directly with GDI.
/// Zero GPU/DirectX swapchain overhead (~0 KB extra VRAM, negligible RAM).
pub unsafe fn paint_line_chart(
    hdc: HDC,
    rect: RECT,
    title: &str,
    values: &[f64],
    colors: ChartColors,
    font_title: HFONT,
    font_axis: HFONT,
) {
    let w = (rect.right - rect.left).max(1);
    let h = (rect.bottom - rect.top).max(1);

    let mem_dc = CreateCompatibleDC(hdc);
    let mem_bmp = CreateCompatibleBitmap(hdc, w, h);
    let old_bmp = SelectObject(mem_dc, mem_bmp);

    let full = RECT { left: 0, top: 0, right: w, bottom: h };

    let bg_brush = CreateSolidBrush(colors.card_bg);
    FillRect(mem_dc, &full, bg_brush);
    DeleteObject(bg_brush);

    let border_brush = CreateSolidBrush(colors.card_border);
    FrameRect(mem_dc, &full, border_brush);
    DeleteObject(border_brush);

    SetBkMode(mem_dc, TRANSPARENT as i32);

    // Chart title
    let old_font = SelectObject(mem_dc, font_title);
    SetTextColor(mem_dc, colors.title_text);
    let mut title_rc = RECT {
        left: 14,
        top: 8,
        right: w - 14,
        bottom: 30,
    };
    let title_w = to_wide(title);
    DrawTextW(
        mem_dc,
        title_w.as_ptr(),
        (title_w.len() - 1) as i32,
        &mut title_rc,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    // Plot area margins
    let plot_left = 42;
    let plot_top = 36;
    let plot_right = w - 14;
    let plot_bottom = h - 14;
    let plot_w = (plot_right - plot_left).max(10);
    let plot_h = (plot_bottom - plot_top).max(10);

    // Horizontal grid lines (0%, 25%, 50%, 75%, 100%)
    SelectObject(mem_dc, font_axis);
    SetTextColor(mem_dc, colors.axis_text);
    let grid_pen = CreatePen(PS_SOLID, 1, colors.grid_line);
    let old_pen = SelectObject(mem_dc, grid_pen);

    for step in 0..=4 {
        let pct = 100 - step * 25;
        let y = plot_top + (plot_h * step) / 4;
        MoveToEx(mem_dc, plot_left, y, null_mut());
        LineTo(mem_dc, plot_right, y);

        let label = to_wide(&format!("{}%", pct));
        let mut lbl_rc = RECT {
            left: 6,
            top: y - 7,
            right: plot_left - 4,
            bottom: y + 8,
        };
        DrawTextW(
            mem_dc,
            label.as_ptr(),
            (label.len() - 1) as i32,
            &mut lbl_rc,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
    }

    // Plot area + stroke
    if values.len() >= 2 {
        let n = values.len();
        let mut pts: Vec<POINT> = Vec::with_capacity(n + 2);

        pts.push(POINT {
            x: plot_left,
            y: plot_bottom,
        });

        for (i, &v) in values.iter().enumerate() {
            let clamped = v.clamp(0.0, 100.0);
            let x = plot_left + ((i as f64 / (n - 1) as f64) * plot_w as f64).round() as i32;
            let y = plot_bottom - ((clamped / 100.0) * plot_h as f64).round() as i32;
            pts.push(POINT { x, y });
        }

        pts.push(POINT {
            x: plot_right,
            y: plot_bottom,
        });

        let null_pen = CreatePen(PS_SOLID, 0, colors.fill);
        let fill_brush = CreateSolidBrush(colors.fill);
        SelectObject(mem_dc, null_pen);
        let old_brush = SelectObject(mem_dc, fill_brush);
        Polygon(mem_dc, pts.as_ptr(), pts.len() as i32);
        SelectObject(mem_dc, old_brush);
        DeleteObject(fill_brush);
        DeleteObject(null_pen);

        let stroke_pen = CreatePen(PS_SOLID, 2, colors.line);
        SelectObject(mem_dc, stroke_pen);
        MoveToEx(mem_dc, pts[1].x, pts[1].y, null_mut());
        for pt in &pts[2..pts.len() - 1] {
            LineTo(mem_dc, pt.x, pt.y);
        }
        DeleteObject(stroke_pen);
    }

    SelectObject(mem_dc, old_pen);
    DeleteObject(grid_pen);
    SelectObject(mem_dc, old_font);

    BitBlt(hdc, rect.left, rect.top, w, h, mem_dc, 0, 0, SRCCOPY);

    SelectObject(mem_dc, old_bmp);
    DeleteObject(mem_bmp);
    DeleteDC(mem_dc);
}
