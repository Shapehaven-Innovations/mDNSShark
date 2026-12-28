import Foundation
import HTTPExchange
import Testing

@Suite struct EnqueueBudgetTests {
    @Test func admitsUntilBudgetThenDrops() {
        var budget = EnqueueBudget(limit: 100)
        let admitted1 = budget.admit(cost: 60)
        #expect(admitted1)
        let admitted2 = budget.admit(cost: 40)
        #expect(admitted2)
        let admitted3 = budget.admit(cost: 1)
        #expect(!admitted3)
        #expect(budget.queued == 100)
    }

    @Test func releaseReopensAdmission() {
        var budget = EnqueueBudget(limit: 100)
        let admitted4 = budget.admit(cost: 100)
        #expect(admitted4)
        let admitted5 = budget.admit(cost: 50)
        #expect(!admitted5)
        budget.release(cost: 100)
        #expect(budget.queued == 0)
        let admitted6 = budget.admit(cost: 50)
        #expect(admitted6)
    }

    @Test func requestChunksCostMoreThanResponseChunks() {
        #expect(EnqueueBudget.cost(of: 1_000, direction: .request) == 5_000)
        #expect(EnqueueBudget.cost(of: 1_000, direction: .response) == 2_000)
    }

    @Test func everyProfileAdmitsTheLargestChunkWhenIdle() {
        for limits in [ExchangeLimits.small, .standard] {
            var budget = EnqueueBudget(limit: limits.queueBudget)
            let admitted7 = budget.admit(cost: EnqueueBudget.cost(of: 65_535, direction: .request))
            #expect(admitted7)
        }
        #expect(ExchangeLimits.small.queueBudget < ExchangeLimits.standard.queueBudget)
    }
}
