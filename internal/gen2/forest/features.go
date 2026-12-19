package forest

import (
	"crypto/hmac"
	"crypto/sha256"
	"math"
	"sort"
	"strings"
)

const width = 20

var fields = []string{"get", "post", "head", "other", "unique_paths", "adjacent_repeat", "method_change", "burst_100ms", "pause_2s", "gap_log_mean", "gap_log_sd", "span_log",
	"gap_zero", "gap_10ms", "gap_50ms", "gap_250ms", "gap_500ms", "gap_1s", "pause_5s", "pause_10s", "gap_min", "gap_q25", "gap_median", "gap_q75", "gap_max", "gap_iqr", "burst_run", "pause_run", "path_peak", "path_once", "path_entropy", "return_two", "first_half_unique", "second_half_unique", "second_half_new", "static", "scripts", "styles", "images", "fonts", "asset_transition", "root", "deep", "depth_mean", "path_length", "same_directory", "unique_directories", "extensionless"}

type Event struct {
	T    int64
	M, P string
}
type sample struct {
	ms                   int64
	verb                 int
	path, dir            [32]byte
	depth, length, asset int
	root, plain          bool
}

func fingerprint(key []byte, value string) (out [32]byte) {
	hasher := hmac.New(sha256.New, key)
	hasher.Write([]byte(value))
	copy(out[:], hasher.Sum(nil))
	return
}

func summarise(event Event, key []byte) (requestSample sample, ok bool) {
	path, _, _ := strings.Cut(event.P, "?")
	path, _, _ = strings.Cut(path, "#")
	if path == "" {
		path = "/"
	}
	if event.T <= 0 || len(path) > 4096 || path[0] != '/' || len(event.M) == 0 || len(event.M) > 32 {
		return
	}
	for _, character := range event.M {
		if character < 'A' || character > 'Z' {
			return
		}
	}
	for _, character := range path {
		if character < 33 || character > 126 {
			return
		}
	}
	requestSample.ms = event.T
	switch event.M {
	case "GET":
		requestSample.verb = 0
	case "POST":
		requestSample.verb = 1
	case "HEAD":
		requestSample.verb = 2
	default:
		requestSample.verb = 3
	}
	index := strings.LastIndexByte(path, '/')
	requestSample.dir = fingerprint(key, path[:index+1])
	requestSample.path = fingerprint(key, path)
	requestSample.root = path == "/"
	requestSample.length = len(path)
	requestSample.depth = strings.Count(path, "/")
	leaf := path[index+1:]
	offset := strings.LastIndexByte(leaf, '.')
	requestSample.plain = offset < 0
	if offset >= 0 {
		switch strings.ToLower(leaf[offset:]) {
		case ".js", ".mjs":
			requestSample.asset = 1
		case ".css":
			requestSample.asset = 2
		case ".jpg", ".jpeg", ".svg", ".webp", ".png", ".gif", ".ico", ".avif":
			requestSample.asset = 3
		case ".woff", ".woff2", ".ttf", ".otf":
			requestSample.asset = 4
		case ".mp4", ".webm", ".map", ".mp3", ".wav":
			requestSample.asset = 5
		}
	}
	return requestSample, true
}

func features(samples []sample) []float64 {
	if len(samples) != width {
		return nil
	}
	featureVector := make([]float64, len(fields))
	var gaps []float64
	counts := map[[32]byte]int{}
	first := map[[32]byte]bool{}
	second := map[[32]byte]bool{}
	dirs := map[[32]byte]bool{}
	burst, pause := 0, 0
	add := func(feature int, enabled bool) {
		if enabled {
			featureVector[feature]++
		}
	}
	for index, requestSample := range samples {
		featureVector[requestSample.verb]++
		counts[requestSample.path]++
		dirs[requestSample.dir] = true
		if index < 10 {
			first[requestSample.path] = true
		} else {
			second[requestSample.path] = true
			add(34, !first[requestSample.path])
		}
		add(35, requestSample.asset != 0)
		if requestSample.asset > 0 && requestSample.asset <= 4 {
			featureVector[35+requestSample.asset]++
		}
		add(41, requestSample.root)
		add(42, requestSample.depth >= 4)
		featureVector[43] += float64(min(requestSample.depth, 12)) / 12
		featureVector[44] += float64(min(requestSample.length, 256)) / 256
		add(47, requestSample.plain)
		if index == 0 {
			continue
		}
		prev := samples[index-1]
		gap := requestSample.ms - prev.ms
		if gap < 0 || gap > 1800000 {
			return nil
		}
		add(5, requestSample.path == prev.path)
		add(6, requestSample.verb != prev.verb)
		add(7, gap <= 100)
		add(8, gap >= 2000)
		logGap := math.Log1p(float64(gap)) / 15
		gaps = append(gaps, logGap)
		featureVector[9] += logGap
		for offset, threshold := range []int64{0, 10, 50, 250, 500, 1000} {
			add(12+offset, gap <= threshold)
		}
		add(18, gap >= 5000)
		add(19, gap >= 10000)
		if gap <= 100 {
			burst++
		} else {
			burst = 0
		}
		if gap >= 2000 {
			pause++
		} else {
			pause = 0
		}
		featureVector[26] = max(featureVector[26], float64(burst))
		featureVector[27] = max(featureVector[27], float64(pause))
		if index >= 2 {
			add(31, requestSample.path == samples[index-2].path)
		}
		add(40, (requestSample.asset > 0) != (prev.asset > 0))
		add(45, requestSample.dir == prev.dir)
	}
	featureVector[4] = float64(len(counts))
	featureVector[9] /= 19
	for _, gap := range gaps {
		featureVector[10] += (gap - featureVector[9]) * (gap - featureVector[9])
	}
	featureVector[10] = math.Sqrt(featureVector[10] / 19)
	featureVector[11] = math.Log1p(float64(samples[19].ms-samples[0].ms)) / 20
	sort.Float64s(gaps)
	for offset, boundary := range []int{0, 4, 9, 14, 18} {
		featureVector[20+offset] = gaps[boundary]
	}
	featureVector[25] = featureVector[23] - featureVector[21]
	for _, requestSample := range samples {
		visits := counts[requestSample.path]
		featureVector[28] = max(featureVector[28], float64(visits))
		add(29, visits == 1)
		featureVector[30] -= math.Log(float64(visits)/20) / math.Log(20) / 20
	}
	featureVector[32] = float64(len(first)) / 10
	featureVector[33] = float64(len(second)) / 10
	featureVector[34] /= 10
	featureVector[46] = float64(len(dirs))
	for _, index := range []int{0, 1, 2, 3, 4, 28, 29, 35, 36, 37, 38, 39, 41, 42, 43, 44, 46, 47} {
		featureVector[index] /= 20
	}
	for _, index := range []int{5, 6, 7, 8, 12, 13, 14, 15, 16, 17, 18, 19, 26, 27, 40, 45} {
		featureVector[index] /= 19
	}
	featureVector[31] /= 18
	for index, value := range featureVector {
		featureVector[index] = math.Round(min(1., value)*1e9) / 1e9
	}
	return featureVector
}
