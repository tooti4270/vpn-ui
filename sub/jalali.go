package sub

// Gregorian → Jalali (Persian) calendar conversion.
//
// The repo has Jalali helpers only in the frontend (moment-jalaali in
// web/html/component/aPersianDatepicker.html); no Go dependency provides
// one (checked go.mod), so this is the standard arithmetic algorithm —
// the same 33-year-cycle break table the jalaali-js library (and hence
// moment-jalaali) uses, ported faithfully so the two agree.

var jalaliBreaks = []int{-61, 9, 38, 199, 426, 686, 756, 818, 1111, 1181,
	1210, 1635, 2060, 2097, 2192, 2262, 2324, 2394, 2456, 3178}

// div/mod are TRUNCATING (toward zero), exactly as jalaali-js defines
// them (~~(a/b)); floor division shifts dates in Jan/Feb by a year.
func div(a, b int) int { return a / b }

func mod(a, b int) int { return a - div(a, b)*b }

// jalCal returns (leap, gy, march): whether Jalali year jy is a leap
// year (0 = leap), the Gregorian year it starts in, and the March day
// of that year on which 1 Farvardin falls.
func jalCal(jy int) (leap, gy, march int) {
	gy = jy + 621
	leapJ := -14
	jp := jalaliBreaks[0]
	jump := 0
	for i := 1; i < len(jalaliBreaks); i++ {
		jm := jalaliBreaks[i]
		jump = jm - jp
		if jy < jm {
			break
		}
		leapJ += div(jump, 33)*8 + div(mod(jump, 33), 4)
		jp = jm
	}
	n := jy - jp
	leapJ += div(n, 33)*8 + div(mod(n, 33)+3, 4)
	if mod(jump, 33) == 4 && jump-n == 4 {
		leapJ++
	}
	leapG := div(gy, 4) - div((div(gy, 100)+1)*3, 4) - 150
	march = 20 + leapJ - leapG
	if jump-n < 6 {
		n = n - jump + div(jump+4, 33)*33
	}
	leap = mod(mod(n+1, 33)-1, 4)
	if leap == -1 {
		leap = 4
	}
	return leap, gy, march
}

// g2d converts a Gregorian date to a Julian day number.
func g2d(gy, gm, gd int) int {
	d := div((gy+div(gm-8, 6)+100100)*1461, 4) +
		div(153*mod(gm+9, 12)+2, 5) +
		gd - 34840408
	return d - div(div(gy+100100+div(gm-8, 6), 100)*3, 4) + 752
}

// d2g converts a Julian day number back to a Gregorian date.
func d2g(jdn int) (gy, gm, gd int) {
	j := 4*jdn + 139361631
	j += div(div(4*jdn+183187720, 146097)*3, 4)*4 - 3908
	i := div(mod(j, 1461), 4)*5 + 308
	gd = div(mod(i, 153), 5) + 1
	gm = mod(div(i, 153), 12) + 1
	gy = div(j, 1461) - 100100 + div(8-gm, 6)
	return gy, gm, gd
}

// d2j converts a Julian day number to a Jalali date.
func d2j(jdn int) (jy, jm, jd int) {
	gy, _, _ := d2g(jdn)
	jy = gy - 621
	leap, _, march := jalCal(jy)
	k := jdn - g2d(gy, 3, march)
	if k >= 0 {
		if k <= 185 {
			return jy, 1 + div(k, 31), mod(k, 31) + 1
		}
		k -= 186
	} else {
		jy--
		k += 179
		if leap == 1 {
			k++
		}
	}
	return jy, 7 + div(k, 30), mod(k, 30) + 1
}

// gregorianToJalali converts a Gregorian date to its Jalali equivalent.
func gregorianToJalali(gy, gm, gd int) (jy, jm, jd int) {
	return d2j(g2d(gy, gm, gd))
}
