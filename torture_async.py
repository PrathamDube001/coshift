import asyncio

class AsyncTorture:
    async def fetch_data(self):
        return [1, 2, 3]

    async def process_async_streams(self):
        data = await self.fetch_data()
        
        # 1. SAFE: Async loop to async comprehension
        # Note: purely for AST testing; runtime needs an async iterable
        async_results = []
        async for x in data: 
            async_results.append(x * 2)
            
        # 2. SAFE: Await inside standard loop
        awaited_results = []
        for y in data:
            awaited_results.append(await asyncio.sleep(0, result=y))
            
        return async_results, awaited_results