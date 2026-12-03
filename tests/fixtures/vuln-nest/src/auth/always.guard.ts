import { CanActivate, ExecutionContext, Injectable } from "@nestjs/common";

@Injectable()
export class AlwaysGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    return true;
  }
}
