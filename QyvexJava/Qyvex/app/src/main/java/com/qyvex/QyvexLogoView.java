package com.qyvex;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.view.View;

/**
 * Native stand-in for the HTML floating logo while the Qyvex UI is collapsed.
 * A 48dp native View keeps the full-screen WebView GONE in that state so it is
 * not composited over the game every frame.
 */
public class QyvexLogoView extends View
{
    private final Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint stroke = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF box = new RectF();

    public QyvexLogoView(Context context)
    {
        super(context);
        stroke.setStyle(Paint.Style.STROKE);
        stroke.setStrokeCap(Paint.Cap.ROUND);
    }

    @Override
    protected void onDraw(Canvas canvas)
    {
        final float w = getWidth();
        final float h = getHeight();
        if (w <= 0f || h <= 0f)
            return;
        final float size = Math.min(w, h);
        final float ox = (w - size) * 0.5f;
        final float oy = (h - size) * 0.5f;
        final float unit = size / 96f;

        fill.setColor(Color.parseColor("#08080A"));
        box.set(ox, oy, ox + size, oy + size);
        canvas.drawRoundRect(box, 24f * unit, 24f * unit, fill);

        stroke.setColor(Color.WHITE);
        stroke.setStrokeWidth(6f * unit);
        canvas.drawCircle(ox + 46f * unit, oy + 46f * unit, 21f * unit, stroke);

        stroke.setColor(Color.parseColor("#F2C67A"));
        stroke.setStrokeWidth(8f * unit);
        canvas.drawLine(ox + 57f * unit, oy + 57f * unit, ox + 74f * unit, oy + 74f * unit, stroke);

        fill.setColor(Color.WHITE);
        canvas.drawCircle(ox + 46f * unit, oy + 46f * unit, 5f * unit, fill);
    }
}
