from functools import partial, wraps
from inspect import iscoroutinefunction, signature

from anyio import CapacityLimiter, to_thread


class RequestConcurrency:
    def __init__(self, maximum: int):
        self.limiter = CapacityLimiter(maximum)

    def wrap(self, function, default_output=None):
        parameters = signature(function, eval_str=True)
        if default_output is not None and parameters.return_annotation is dict:
            parameters = parameters.replace(return_annotation=default_output)
        asynchronous = iscoroutinefunction(function)

        @wraps(function)
        async def limited(*args, **kwargs):
            if asynchronous:
                return await function(*args, **kwargs)
            return await to_thread.run_sync(partial(function, *args, **kwargs), limiter=self.limiter)

        limited.__signature__ = parameters
        limited.__annotations__ = {
            **{name: param.annotation for name, param in parameters.parameters.items()},
            "return": parameters.return_annotation,
        }
        return limited
