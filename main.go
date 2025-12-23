package main

import "github.com/vishal-kanna/zk-circuits/testing"

func main() {
	// cubic.CubicCircuitVerify()
	// mimc.MimcVerify()
	// eddsa.VerifyEddsa()
	// merkle.MerkleCircuitVerify()
	// rollup.Rollup()
	testing.VerifyTesting()

	// go func() {
	// 	for {
	// 		select {
	// 		default:
	// 			fmt.Println("Doing work")
	// 		}
	// 	}
	// }()

	// time.Sleep(time.Second * 10)

	// done := make(chan int)

	// defer close(done)

	// randNumFetecher := func() int { return rand.Intn(5000000000) }
	// randIntStream := repeatFunc(done, randNumFetecher)
	// // primeStream := primeFinder(done, randIntStream)

	// // fan out

	// CPUCount := runtime.NumCPU()
	// primeFinderChannels := make([]<-chan int, CPUCount)

	// for i := 0; i < CPUCount; i++ {
	// 	primeFinderChannels[i] = primeFinder(done, randIntStream)
	// }

	// // fan-in
	// fanndedInStream := fanIn(done, primeFinderChannels...)
	// for rando := range take(done, fanndedInStream, 10) {
	// 	fmt.Println(rando)
	// }

}

// func fanIn[T any](done <-chan int, channels ...<-chan T) <-chan T {
// 	var wg sync.WaitGroup
// 	fannedInStream := make(chan T)

// 	transfer := func(c <-chan T) {
// 		defer wg.Done()
// 		for i := range c {
// 			select {
// 			case <-done:
// 				return
// 			case fannedInStream <- i:
// 			}
// 		}
// 	}

// 	for _, c := range channels {
// 		wg.Add(1)
// 		go transfer(c)
// 	}

// 	go func() {
// 		wg.Wait()
// 		close(fannedInStream)
// 	}()

// 	return fannedInStream
// }

// func repeatFunc[T any, k any](done <-chan k, fn func() T) <-chan T {
// 	stream := make(chan T)

// 	go func() {
// 		defer close(stream)
// 		for {
// 			select {
// 			case <-done:
// 				return
// 			case stream <- fn():
// 			}
// 		}
// 	}()
// 	return stream
// }

// func take[T any, K any](done <-chan K, stream <-chan T, n int) <-chan T {
// 	taken := make(chan T)

// 	go func() {
// 		defer close(taken)
// 		for i := 0; i < n; i++ {
// 			select {
// 			case <-done:
// 				return
// 			case taken <- <-stream:
// 			}
// 		}
// 	}()

// 	return taken
// }

// func primeFinder(done <-chan int, randIntStream <-chan int) <-chan int {
// 	isPrime := func(randomInt int) bool {
// 		for i := randomInt - 1; i > 1; i-- {
// 			if randomInt%i == 0 {
// 				return false
// 			}
// 		}
// 		return true
// 	}

// 	primes := make(chan int)

// 	go func() {
// 		defer close(primes)
// 		for {
// 			select {
// 			case <-done:
// 				return
// 			case randomInt := <-randIntStream:
// 				if isPrime(randomInt) {
// 					primes <- randomInt
// 				}
// 			}
// 		}
// 	}()

// 	return primes
// }
