use objc2::{AnyThread, runtime::AnyObject};
use objc2_app_kit::{
    NSAppearanceCustomization, NSAppearanceNameAqua, NSAppearanceNameDarkAqua,
    NSAppearanceNameVibrantDark, NSAppearanceNameVibrantLight, NSBitmapImageRep,
    NSCalibratedRGBColorSpace, NSColor, NSFont, NSFontAttributeName, NSFontWeightMedium,
    NSForegroundColorAttributeName, NSGraphicsContext, NSStringDrawing,
};
use objc2_foundation::{MainThreadMarker, NSArray, NSDictionary, NSPoint, NSSize, NSString};

const SPEED_TEXT_W_PX: usize = 108;
const SPEED_TEXT_H_PX: usize = crate::icons::MACOS_TRAY_SIZE as usize;

#[derive(Default)]
pub(super) struct SpeedMaskCache {
    up: String,
    down: String,
    mask: Vec<u8>,
    width: usize,
    height: usize,
}

impl SpeedMaskCache {
    pub(super) fn get_or_render(&mut self, up: u64, down: u64) -> (&[u8], usize, usize) {
        let up_text = crate::icons::format_compact_speed(up);
        let down_text = crate::icons::format_compact_speed(down);
        if self.mask.is_empty() || self.up != up_text || self.down != down_text {
            let (mask, width, height) =
                rasterize_speed_mask(&up_text, &down_text).unwrap_or_else(|| {
                    crate::icons::macos_speed_text_mask_fallback(&up_text, &down_text)
                });
            self.up = up_text;
            self.down = down_text;
            self.mask = mask;
            self.width = width;
            self.height = height;
        }
        (&self.mask, self.width, self.height)
    }
}

pub(super) fn menu_bar_is_dark(icon: &tray_icon::TrayIcon) -> bool {
    let Some(mtm) = MainThreadMarker::new() else {
        return true;
    };
    let Some(item) = icon.ns_status_item() else {
        return true;
    };
    let Some(button) = item.button(mtm) else {
        return true;
    };
    let appearance = NSAppearanceCustomization::effectiveAppearance(&*button);
    let names = unsafe {
        NSArray::from_slice(&[
            NSAppearanceNameAqua,
            NSAppearanceNameDarkAqua,
            NSAppearanceNameVibrantLight,
            NSAppearanceNameVibrantDark,
        ])
    };
    let Some(matched) = appearance.bestMatchFromAppearancesWithNames(&names) else {
        return true;
    };
    unsafe {
        matched.isEqualToString(NSAppearanceNameDarkAqua)
            || matched.isEqualToString(NSAppearanceNameVibrantDark)
    }
}

struct GraphicsStateGuard;

impl Drop for GraphicsStateGuard {
    fn drop(&mut self) {
        NSGraphicsContext::restoreGraphicsState_class();
    }
}

pub(super) fn rasterize_speed_mask(
    up_text: &str,
    down_text: &str,
) -> Option<(Vec<u8>, usize, usize)> {
    objc2::rc::autoreleasepool(|_| {
        let w_px = SPEED_TEXT_W_PX;
        let h_px = SPEED_TEXT_H_PX;
        let w_pt = w_px as f64 / 2.0;
        let h_pt = h_px as f64 / 2.0;

        // SAFETY: `planes` is null so AppKit allocates and owns the 8-bit premultiplied RGBA
        // backing buffer (`bytesPerRow = w_px * 4`). We zero-fill it before drawing.
        let rep = unsafe {
            NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel(
                NSBitmapImageRep::alloc(),
                std::ptr::null_mut(),
                w_px as isize,
                h_px as isize,
                8,
                4,
                true,
                false,
                NSCalibratedRGBColorSpace,
                (w_px * 4) as isize,
                32,
            )
        }?;
        rep.setSize(NSSize::new(w_pt, h_pt));

        let bytes_per_row = usize::try_from(rep.bytesPerRow()).ok()?;
        let ptr = rep.bitmapData();
        if ptr.is_null() || bytes_per_row < w_px * 4 {
            return None;
        }
        // SAFETY: `bitmapData` points to at least `bytes_per_row * h_px` writable bytes owned by `rep`.
        unsafe {
            std::ptr::write_bytes(ptr, 0, bytes_per_row * h_px);
        }

        let ctx = NSGraphicsContext::graphicsContextWithBitmapImageRep(&rep)?;
        NSGraphicsContext::saveGraphicsState_class();
        let _guard = GraphicsStateGuard;
        NSGraphicsContext::setCurrentContext(Some(&ctx));

        let font =
            NSFont::monospacedDigitSystemFontOfSize_weight(9.0, unsafe { NSFontWeightMedium });
        let color = NSColor::whiteColor();
        let font_obj: &AnyObject = &font;
        let color_obj: &AnyObject = &color;
        // SAFETY: `NSFontAttributeName` maps to `NSFont` and `NSForegroundColorAttributeName`
        // maps to `NSColor`. Both objects stay alive for the duration of `attrs`.
        let attrs = unsafe {
            NSDictionary::from_slices(
                &[NSFontAttributeName, NSForegroundColorAttributeName],
                &[font_obj, color_obj],
            )
        };

        let sample = NSString::from_str("0");
        let up_arrow = NSString::from_str("↑");
        let down_arrow = NSString::from_str("↓");
        let up_ns = NSString::from_str(up_text);
        let down_ns = NSString::from_str(down_text);

        // SAFETY: `attrs` contains valid AppKit string-drawing keys and value types.
        unsafe {
            let sample_h = sample.sizeWithAttributes(Some(&attrs)).height;
            let up_w = up_ns.sizeWithAttributes(Some(&attrs)).width;
            let down_w = down_ns.sizeWithAttributes(Some(&attrs)).width;

            let half = h_pt * 0.5;
            let top_y = half + (half - sample_h) * 0.5 - 0.5;
            let bot_y = (half - sample_h) * 0.5 + 0.5;
            let arrow_x = 2.0;
            let right_edge = w_pt - 2.0;
            let min_value_x = 10.0;

            up_arrow.drawAtPoint_withAttributes(NSPoint::new(arrow_x, top_y), Some(&attrs));
            up_ns.drawAtPoint_withAttributes(
                NSPoint::new((right_edge - up_w).max(min_value_x), top_y),
                Some(&attrs),
            );
            down_arrow.drawAtPoint_withAttributes(NSPoint::new(arrow_x, bot_y), Some(&attrs));
            down_ns.drawAtPoint_withAttributes(
                NSPoint::new((right_edge - down_w).max(min_value_x), bot_y),
                Some(&attrs),
            );
        }
        ctx.flushGraphics();
        drop(_guard);

        // SAFETY: `bitmapData` holds `bytes_per_row * h_px` initialized RGBA bytes.
        let raw = unsafe { std::slice::from_raw_parts(ptr, bytes_per_row * h_px) };
        let mut alpha = Vec::with_capacity(w_px * h_px);
        for y in 0..h_px {
            let row = &raw[y * bytes_per_row..y * bytes_per_row + w_px * 4];
            for x in 0..w_px {
                alpha.push(row[x * 4 + 3]);
            }
        }
        Some((alpha, w_px, h_px))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row_range_alpha_sum(mask: &[u8], w: usize, rows: std::ops::Range<usize>) -> u64 {
        rows.flat_map(|y| &mask[y * w..(y + 1) * w])
            .map(|&a| u64::from(a))
            .sum()
    }

    #[test]
    fn appkit_speed_mask_stacks_upload_top_and_download_bottom_without_clipping() {
        let (mask, w, h) =
            rasterize_speed_mask("12.3 K/s", "99.9 M/s").expect("AppKit bitmap rasterization");
        assert_eq!((w, h), (SPEED_TEXT_W_PX, SPEED_TEXT_H_PX));
        assert_eq!(mask.len(), w * h);

        let top_sum = row_range_alpha_sum(&mask, w, 0..(h / 2));
        let bot_sum = row_range_alpha_sum(&mask, w, (h / 2)..h);
        assert!(top_sum > 0 && bot_sum > 0);

        let (up_heavy, _, _) =
            rasterize_speed_mask("99.9 M/s", "0 B/s").expect("upload-heavy rasterization");
        let up_heavy_top = row_range_alpha_sum(&up_heavy, w, 0..(h / 2));
        let up_heavy_bot = row_range_alpha_sum(&up_heavy, w, (h / 2)..h);
        assert!(
            up_heavy_top > up_heavy_bot,
            "upload row should stay on top half (top={up_heavy_top}, bot={up_heavy_bot})"
        );

        let (down_heavy, _, _) =
            rasterize_speed_mask("0 B/s", "99.9 M/s").expect("download-heavy rasterization");
        let down_heavy_top = row_range_alpha_sum(&down_heavy, w, 0..(h / 2));
        let down_heavy_bot = row_range_alpha_sum(&down_heavy, w, (h / 2)..h);
        assert!(
            down_heavy_bot > down_heavy_top,
            "download row should stay on bottom half (top={down_heavy_top}, bot={down_heavy_bot})"
        );

        for text in ["1023 B/s", "99.9 M/s", "999 M/s"] {
            let (sample_mask, sample_w, sample_h) =
                rasterize_speed_mask(text, text).expect("longest rate rasterization");
            for y in 0..sample_h {
                assert_eq!(
                    sample_mask[y * sample_w + (sample_w - 1)],
                    0,
                    "right-edge column clipped for {text:?} at row {y}"
                );
            }
        }
    }
}
