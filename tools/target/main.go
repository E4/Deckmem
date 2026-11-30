// Command target is a tiny fake "game" for testing Deckmem/scanmem locally.
// It keeps an int32 health and a float32 ammo value in memory; press Enter to
// take damage and fire, so you can practise exact and relative scans.
package main

import (
	"bufio"
	"fmt"
	"os"
)

func main() {
	health := new(int32)
	ammo := new(float32)
	*health, *ammo = 100, 30

	fmt.Printf("target running, PID %d\n", os.Getpid())
	fmt.Printf("health @ %p, ammo @ %p\n", health, ammo)
	in := bufio.NewScanner(os.Stdin)
	for {
		fmt.Printf("health=%d ammo=%.1f  (Enter = hit & shoot, q = quit) ", *health, *ammo)
		if !in.Scan() || in.Text() == "q" {
			return
		}
		*health -= 7
		*ammo -= 1.5
	}
}
