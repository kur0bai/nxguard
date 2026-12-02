import { Injectable } from "@nestjs/common";

@Injectable()
export class UsersService {
  constructor(private readonly repo: any) {}

  search(name: string) {
    return this.repo.query(`SELECT * FROM users WHERE name = '${name}'`);
  }

  create(data: any) {
    return this.repo.save(data);
  }

  remove(id: string) {
    return this.repo.delete(id);
  }
}
