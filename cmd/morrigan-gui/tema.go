// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Il tema Next: fondo blu notte, linee sottili, ciano per gli accenti,
// magenta per il critico, ambra per l'attenzione; tutto in CoreHack Mono.

package main

import (
	_ "embed"
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

//go:embed risorse/CoreHackMono.ttf
var fontMono []byte

//go:embed risorse/morrigan.png
var iconaPNG []byte

var (
	risorsaFont  = &carattere{Resource: fyne.NewStaticResource("CoreHackMono.ttf", fontMono)}
	risorsaIcona = fyne.NewStaticResource("morrigan.png", iconaPNG)
)

// i colori del tema Next di Core:Hack
var (
	cFondo     = esa(0x06080e)
	cSuperf    = esa(0x0a1018)
	cPannello  = esa(0x0f2a36)
	cLinea     = esa(0x1f3242)
	cTesto     = esa(0xd8f6ff)
	cTestoDim  = esa(0x7f97ab)
	cAccento   = esa(0x19f0ff)
	cCritico   = esa(0xff2bd6)
	cAttenzion = esa(0xffb020)
	cOK        = esa(0x39ff88)
)

func esa(v uint32) color.NRGBA {
	return color.NRGBA{R: uint8(v >> 16), G: uint8(v >> 8), B: uint8(v), A: 0xff}
}

func alfa(c color.NRGBA, a float64) color.NRGBA {
	c.A = uint8(a * 255)
	return c
}

// temaNext: sempre scuro, qualunque sia la variante del sistema.
type temaNext struct {
	// scala: pixel reali per unità logica della finestra (0 = non si sa)
	scala float32
}

func (temaNext) Color(n fyne.ThemeColorName, _ fyne.ThemeVariant) color.Color {
	switch n {
	case theme.ColorNameBackground:
		return cFondo
	case theme.ColorNameButton:
		return cPannello
	case theme.ColorNameDisabledButton:
		return cSuperf
	case theme.ColorNameDisabled, theme.ColorNamePlaceHolder:
		return cTestoDim
	case theme.ColorNameError:
		return cCritico
	case theme.ColorNameFocus:
		return alfa(cAccento, 0.5)
	case theme.ColorNameForeground:
		return cTesto
	case theme.ColorNameForegroundOnPrimary, theme.ColorNameForegroundOnSuccess, theme.ColorNameForegroundOnWarning:
		return cFondo
	case theme.ColorNameForegroundOnError:
		return cFondo
	case theme.ColorNameHeaderBackground:
		return cSuperf
	case theme.ColorNameHover:
		return alfa(cAccento, 0.16)
	case theme.ColorNameHyperlink:
		return cAccento
	case theme.ColorNameInputBackground:
		return cSuperf
	case theme.ColorNameInputBorder:
		return cLinea
	case theme.ColorNameMenuBackground, theme.ColorNameOverlayBackground:
		return cSuperf
	case theme.ColorNamePressed:
		return alfa(cAccento, 0.3)
	case theme.ColorNamePrimary:
		return cAccento
	case theme.ColorNameScrollBar:
		return alfa(cAccento, 0.35)
	case theme.ColorNameScrollBarBackground:
		return alfa(cLinea, 0.4)
	case theme.ColorNameSelection:
		return alfa(cAccento, 0.25)
	case theme.ColorNameSeparator:
		return cLinea
	case theme.ColorNameShadow:
		return color.NRGBA{A: 0x80}
	case theme.ColorNameSuccess:
		return cOK
	case theme.ColorNameWarning:
		return cAttenzion
	}
	return theme.DefaultTheme().Color(n, theme.VariantDark)
}

func (temaNext) Font(fyne.TextStyle) fyne.Resource { return risorsaFont }

func (temaNext) Icon(n fyne.ThemeIconName) fyne.Resource { return theme.DefaultTheme().Icon(n) }

func (t temaNext) Size(n fyne.ThemeSizeName) float32 {
	switch n {
	case theme.SizeNameText:
		return corpoIntero(13, t.scala)
	case theme.SizeNameCaptionText:
		return corpoIntero(11, t.scala)
	case theme.SizeNameHeadingText:
		return corpoIntero(20, t.scala)
	case theme.SizeNameSubHeadingText:
		return corpoIntero(15, t.scala)
	case theme.SizeNameInputRadius, theme.SizeNameSelectionRadius:
		return 0
	case theme.SizeNameInputBorder:
		return 1
	case theme.SizeNamePadding:
		return 4
	case theme.SizeNameInnerPadding:
		return 7
	}
	return theme.DefaultTheme().Size(n)
}
